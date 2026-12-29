"""[N3.1–N3.4] F1: Bộ đếm hạn mức, lịch 7x48, idle 5p, cảnh báo/ân hạn & chống chỉnh giờ.

- [N3.1] Hạn mức riêng ngày thường/cuối tuần, ma trận lịch 7x48, khóa Session 0.
- [N3.2] Thời gian thực qua Win32 `GetLastInputInfo` + kiểm tra session lock + loại trừ idle >= 5p.
- [N3.3] Cảnh báo 10/5/1 phút, khoảng ân hạn 60 giây, bảo toàn chức năng khẩn cấp NT6.
- [N3.4] Chống chỉnh đồng hồ hệ thống (lùi 3 giờ) bằng `time.monotonic()` + neo giờ server
  + phát hiện nhảy đồng hồ cục bộ, và bộ đếm ngân sách độc lập theo nhóm ứng dụng.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
from typing import Any

from agent.service.local_store import LocalStore
from shared.constants import (
    GRACE_PERIOD_SEC,
    IDLE_THRESHOLD_SEC,
    WARNING_THRESHOLDS_MIN,
    default_policy_rules,
)

logger = logging.getLogger(__name__)


def _local_now() -> datetime:
    return datetime.now().astimezone()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def get_system_idle_seconds() -> float:
    """Đo số giây không có thao tác chuột/bàn phím qua Win32 GetLastInputInfo."""
    if sys.platform != "win32":
        return 0.0
    try:
        import ctypes
        from ctypes import wintypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        tick_count = ctypes.windll.kernel32.GetTickCount()
        elapsed_ms = (tick_count - lii.dwTime) & 0xFFFFFFFF
        return float(elapsed_ms) / 1000.0
    except Exception:
        return 0.0


def is_running_in_session_zero() -> bool:
    """Kiểm tra tiến trình hiện tại có đang chạy trong Session 0 (LocalSystem Service) không."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        proc_session = wintypes.DWORD(0)
        if kernel32.ProcessIdToSessionId(
            kernel32.GetCurrentProcessId(), ctypes.byref(proc_session)
        ):
            return proc_session.value == 0
        return False
    except Exception:
        return False


def is_session_locked() -> bool:
    """Kiểm tra màn hình/phiên người dùng có đang bị khóa (tương thích Session 0)."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        wtsapi32 = ctypes.windll.wtsapi32
        user32 = ctypes.windll.user32

        console_session_id = kernel32.WTSGetActiveConsoleSessionId()
        if console_session_id != 0xFFFFFFFF:
            # WTSConnectState = 8; 0 = WTSActive
            buf = ctypes.c_void_p()
            bytes_ret = wintypes.DWORD(0)
            wtsapi32.WTSQuerySessionInformationW.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(wintypes.DWORD),
            ]
            wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
            if wtsapi32.WTSQuerySessionInformationW(
                None, console_session_id, 8, ctypes.byref(buf), ctypes.byref(bytes_ret)
            ):
                try:
                    if buf.value and bytes_ret.value >= ctypes.sizeof(ctypes.c_int):
                        state = ctypes.cast(buf, ctypes.POINTER(ctypes.c_int)).contents.value
                        if state != 0:
                            return True
                finally:
                    wtsapi32.WTSFreeMemory(buf)

        # Kiểm tra bổ sung bằng OpenInputDesktop khi chạy ở phiên tương tác (không phải Session 0)
        if not is_running_in_session_zero():
            DESKTOP_SWITCHDESKTOP = 0x0100
            UOI_NAME = 2
            hdesk = user32.OpenInputDesktop(0, False, DESKTOP_SWITCHDESKTOP)
            if not hdesk:
                return True
            try:
                buf_len = wintypes.DWORD(0)
                name_buf = ctypes.create_unicode_buffer(256)
                if user32.GetUserObjectInformationW(
                    hdesk,
                    UOI_NAME,
                    name_buf,
                    ctypes.sizeof(name_buf),
                    ctypes.byref(buf_len),
                ):
                    desk_name = name_buf.value.strip()
                    if desk_name and desk_name.lower() != "default":
                        return True
            finally:
                user32.CloseDesktop(hdesk)
        return False
    except Exception:
        return False


def lock_active_user_session() -> dict[str, Any]:
    """Khóa phiên người dùng đang hoạt động (tương thích Session 0 của LocalSystem)."""
    if sys.platform != "win32":
        return {
            "ok": False,
            "method": "unsupported_platform",
            "nt6_os_emergency_preserved": True,
        }

    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        wtsapi32 = ctypes.windll.wtsapi32

        proc_session = wintypes.DWORD(0)
        kernel32.ProcessIdToSessionId(
            kernel32.GetCurrentProcessId(), ctypes.byref(proc_session)
        )

        if is_running_in_session_zero():
            console_session_id = kernel32.WTSGetActiveConsoleSessionId()
            if console_session_id == 0xFFFFFFFF:
                return {
                    "ok": False,
                    "method": "wts_no_active_console",
                    "nt6_os_emergency_preserved": True,
                }
            wtsapi32.WTSDisconnectSession.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.BOOL,
            ]
            wtsapi32.WTSDisconnectSession.restype = wintypes.BOOL
            ok = bool(wtsapi32.WTSDisconnectSession(None, console_session_id, False))
            return {
                "ok": ok,
                "method": "WTSDisconnectSession",
                "session_id": int(console_session_id),
                "nt6_os_emergency_preserved": True,
            }

        ok = bool(user32.LockWorkStation())
        return {
            "ok": ok,
            "method": "LockWorkStation",
            "session_id": int(proc_session.value),
            "nt6_os_emergency_preserved": True,
        }
    except Exception as exc:
        logger.warning("Không khóa được phiên người dùng Windows: %s", exc)
        return {
            "ok": False,
            "method": "win32_error",
            "error": str(exc),
            "nt6_os_emergency_preserved": True,
        }


class TimeEnforcer:
    """Bộ thực thi hạn mức thời gian sử dụng và ma trận lịch tuần 7x48 (F1)."""

    def __init__(
        self,
        store: LocalStore | None = None,
        policy_rules: dict[str, Any] | None = None,
        policy_id: int | None = None,
        lock_fn: Callable[[], Any] | None = None,
        idle_fn: Callable[[], float] | None = None,
        session_locked_fn: Callable[[], bool] | None = None,
        on_notification: Callable[[dict[str, Any]], None] | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        local_now_fn: Callable[[], datetime] | None = None,
        relock_cooldown_sec: float = 3.0,
    ) -> None:
        self.store = store
        self._policy_rules: dict[str, Any] = dict(policy_rules or default_policy_rules())
        self._policy_id = policy_id
        self._lock_fn = lock_fn or lock_active_user_session
        self._idle_fn = idle_fn or get_system_idle_seconds
        self._session_locked_fn = session_locked_fn or is_session_locked
        self._on_notification = on_notification
        self._monotonic_fn = monotonic_fn
        self._local_now_fn = local_now_fn or _local_now
        self._lock = threading.RLock()

        now_local = self._local_now_fn()
        self._date_key: str = now_local.date().isoformat()
        self._used_sec: float = 0.0
        self._bonus_sec: float = 0.0
        self._app_group_used: dict[str, float] = {}
        self._warnings_sent: set[int] = set()
        self._grace_started_mono: float | None = None
        self._last_tick_mono: float = float(self._monotonic_fn())
        self._last_persist_mono: float = self._last_tick_mono

        self._locked: bool = False
        self._lock_source: str = "none"
        self._lock_reason: str = ""
        self._relock_cooldown_sec: float = max(0.5, float(relock_cooldown_sec))
        self._last_lock_call_mono: float = -9999.0
        self._offline_expired: bool = False
        self._offline_expired_reason: str = ""

        # Tín hiệu hoạt động mới nhất do Tray UI gửi lên (phục vụ Session 0)
        self._tray_idle_sec: float | None = None
        self._tray_session_locked: bool | None = None
        self._tray_activity_mono: float | None = None
        self._last_idle_sec: float = 0.0
        self._last_session_locked: bool = False

        # [N3.4] Chống chỉnh đồng hồ hệ thống bằng đồng hồ đơn điệu + neo giờ server
        self._server_time_anchor_utc: datetime | None = None
        self._server_anchor_mono: float | None = None
        self._last_wall_utc: datetime = self._local_now_fn().astimezone(timezone.utc)
        self._clock_tampering_detected: bool = False
        self._last_clock_skew_sec: float = 0.0
        self._last_tamper_log_mono: float = -9999.0

        self._load_state_for_date(self._date_key)

    def sync_server_time(
        self,
        server_time_utc: datetime,
        clock_skew_sec: int | None = None,
    ) -> None:
        """Neo mốc thời gian chuẩn từ OGK-Server để miễn nhiễm khi trẻ lùi giờ Windows."""
        with self._lock:
            srv = (
                server_time_utc.replace(tzinfo=timezone.utc)
                if server_time_utc.tzinfo is None
                else server_time_utc.astimezone(timezone.utc)
            )
            now_mono = float(self._monotonic_fn())
            self._server_time_anchor_utc = srv
            self._server_anchor_mono = now_mono
            if clock_skew_sec is not None:
                self._last_clock_skew_sec = float(clock_skew_sec)
                if abs(float(clock_skew_sec)) > 120.0:
                    self._record_clock_tampering(
                        now_mono,
                        float(clock_skew_sec),
                        f"Đồng hồ máy lệch {abs(int(clock_skew_sec))}s so với OGK-Server.",
                    )

    def get_trusted_utc_now(self) -> datetime:
        """Trả về giờ UTC đáng tin cậy (dùng neo giờ server + monotonic nếu đã sync)."""
        with self._lock:
            if (
                self._server_time_anchor_utc is not None
                and self._server_anchor_mono is not None
            ):
                elapsed = max(0.0, float(self._monotonic_fn()) - self._server_anchor_mono)
                return self._server_time_anchor_utc + timedelta(seconds=elapsed)
            return self._local_now_fn().astimezone(timezone.utc)

    def get_trusted_local_now(self) -> datetime:
        """Trả về giờ local đáng tin cậy dựa theo múi giờ hiện tại."""
        tz = self._local_now_fn().tzinfo
        return self.get_trusted_utc_now().astimezone(tz)

    def _record_clock_tampering(self, now_mono: float, skew_sec: float, reason: str) -> None:
        self._clock_tampering_detected = True
        self._last_clock_skew_sec = skew_sec
        if (now_mono - self._last_tamper_log_mono) >= 60.0:
            self._last_tamper_log_mono = now_mono
            self._emit_event(
                "quota_warning",
                "clock_tampering_detected",
                min(86400, int(abs(skew_sec))),
            )
            self._notify(
                {
                    "type": "clock_tampering",
                    "subject": "clock_tampering_detected",
                    "skew_sec": round(skew_sec, 1),
                    "reason": reason,
                    "rule_author": self._rule_author(),
                    "ts": _utc_now().isoformat(),
                }
            )

    def _check_clock_tampering(self, now_mono: float, delta_mono: float, wall_local: datetime) -> None:
        wall_utc = wall_local.astimezone(timezone.utc)
        wall_delta = (wall_utc - self._last_wall_utc).total_seconds()
        self._last_wall_utc = wall_utc

        # Phát hiện nhảy đồng hồ cục bộ ngay cả khi chưa từng sync server
        jump_sec = wall_delta - delta_mono
        if abs(jump_sec) > 120.0:
            self._record_clock_tampering(
                now_mono,
                jump_sec,
                f"Phát hiện chỉnh đồng hồ hệ thống đột ngột ({int(jump_sec)}s).",
            )
            return

        if (
            self._server_time_anchor_utc is not None
            and self._server_anchor_mono is not None
        ):
            trusted_utc = self._server_time_anchor_utc + timedelta(
                seconds=max(0.0, now_mono - self._server_anchor_mono)
            )
            srv_skew = (wall_utc - trusted_utc).total_seconds()
            if abs(srv_skew) > 120.0:
                self._record_clock_tampering(
                    now_mono,
                    srv_skew,
                    f"Đồng hồ hệ thống lệch {abs(int(srv_skew))}s so với giờ máy chủ.",
                )

    # --- [N3.4] Ngân sách độc lập theo nhóm ứng dụng ---

    def _app_group_budgets(self) -> list[dict[str, Any]]:
        app_rules = self._policy_rules.get("app_rules") or {}
        budgets = app_rules.get("app_group_budgets") or []
        return budgets if isinstance(budgets, list) else []

    def record_app_group_usage(
        self,
        active_process_names: Iterable[str],
        delta_sec: float,
    ) -> dict[str, float]:
        """Cộng thời gian sử dụng độc lập cho từng nhóm ứng dụng đang chạy."""
        if delta_sec <= 0.0:
            return dict(self._app_group_used)
        active_lower = {str(n).strip().lower() for n in active_process_names if str(n).strip()}
        if not active_lower:
            return dict(self._app_group_used)

        with self._lock:
            changed = False
            for budget in self._app_group_budgets():
                group_name = str(budget.get("group") or "").strip().lower()
                apps = {
                    str(a).strip().lower() for a in (budget.get("apps") or []) if str(a).strip()
                }
                if not group_name or not apps:
                    continue
                if active_lower.intersection(apps):
                    self._app_group_used[group_name] = (
                        self._app_group_used.get(group_name, 0.0) + float(delta_sec)
                    )
                    changed = True
            if changed:
                self._persist_state(force=False)
            return dict(self._app_group_used)

    def get_app_group_status(self) -> dict[str, dict[str, Any]]:
        """Trả trạng thái đã dùng / hạn mức từng nhóm ứng dụng (None = không giới hạn)."""
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for budget in self._app_group_budgets():
                group_name = str(budget.get("group") or "").strip().lower()
                if not group_name:
                    continue
                raw_limit = budget.get("daily_limit_minutes")
                limit_sec = (
                    float(max(1, int(raw_limit)) * 60) if raw_limit is not None else None
                )
                used_sec = float(self._app_group_used.get(group_name, 0.0))
                exceeded = limit_sec is not None and used_sec >= limit_sec
                out[group_name] = {
                    "group": group_name,
                    "used_sec": round(used_sec, 2),
                    "limit_sec": limit_sec,
                    "remaining_sec": (
                        round(max(0.0, limit_sec - used_sec), 2)
                        if limit_sec is not None
                        else None
                    ),
                    "unlimited": limit_sec is None,
                    "exceeded": exceeded,
                    "apps": [str(a).strip().lower() for a in (budget.get("apps") or [])],
                }
            return out

    def get_exceeded_app_groups(self) -> dict[str, dict[str, Any]]:
        """Trả danh sách các nhóm ứng dụng đã vượt ngân sách trong ngày."""
        return {
            name: info
            for name, info in self.get_app_group_status().items()
            if info["exceeded"]
        }

    def _idle_threshold_sec(self) -> float:
        return float(max(30, int(self._policy_rules.get("idle_threshold_sec", IDLE_THRESHOLD_SEC))))

    def _grace_period_sec(self) -> float:
        return float(max(0, int(self._policy_rules.get("grace_period_sec", GRACE_PERIOD_SEC))))

    def _warning_thresholds_min(self) -> list[int]:
        raw = self._policy_rules.get("warning_thresholds_min")
        if not isinstance(raw, list) or not raw:
            return list(WARNING_THRESHOLDS_MIN)
        cleaned = sorted({int(x) for x in raw if int(x) > 0}, reverse=True)
        return cleaned or list(WARNING_THRESHOLDS_MIN)

    def update_tray_activity(
        self,
        idle_sec: float | None = None,
        session_locked: bool | None = None,
    ) -> None:
        """Nhận số giây idle và trạng thái khóa màn hình từ Tray UI (chạy trong phiên user)."""
        with self._lock:
            if idle_sec is not None:
                self._tray_idle_sec = max(0.0, float(idle_sec))
            if session_locked is not None:
                self._tray_session_locked = bool(session_locked)
            self._tray_activity_mono = float(self._monotonic_fn())

    def _sample_activity(self, now_mono: float) -> tuple[float, bool]:
        use_tray = (
            self._tray_activity_mono is not None
            and (now_mono - self._tray_activity_mono) <= 15.0
        )
        wts_locked = False
        try:
            wts_locked = bool(self._session_locked_fn())
        except Exception:
            wts_locked = False

        if use_tray and self._tray_session_locked is not None:
            sess_locked = bool(self._tray_session_locked) or wts_locked
        else:
            sess_locked = wts_locked

        if use_tray and self._tray_idle_sec is not None:
            idle_sec = float(self._tray_idle_sec)
        else:
            try:
                idle_sec = max(0.0, float(self._idle_fn()))
            except Exception:
                idle_sec = 0.0

        self._last_idle_sec = idle_sec
        self._last_session_locked = sess_locked
        return idle_sec, sess_locked

    def _rule_author(self) -> str:
        author = str(self._policy_rules.get("rule_author") or "").strip()
        return author or "Phụ huynh"

    def _load_state_for_date(self, date_key: str) -> None:
        if self.store is None:
            return
        state = self.store.load_quota_state(date_key)
        self._used_sec = max(0.0, float(state.get("used_sec", 0.0)))
        self._bonus_sec = max(0.0, float(state.get("bonus_sec", 0.0)))
        raw_groups = state.get("app_group_used") or {}
        self._app_group_used = {
            str(k): max(0.0, float(v)) for k, v in raw_groups.items()
        }
        self._warnings_sent = {int(x) for x in (state.get("warnings_sent") or [])}

    def _persist_state(self, force: bool = False) -> None:
        if self.store is None:
            return
        now_mono = float(self._monotonic_fn())
        if not force and (now_mono - self._last_persist_mono) < 5.0:
            return
        self.store.save_quota_state(
            date_key=self._date_key,
            used_sec=self._used_sec,
            bonus_sec=self._bonus_sec,
            app_group_used=self._app_group_used,
            warnings_sent=sorted(self._warnings_sent),
        )
        self._last_persist_mono = now_mono

    def _emit_event(self, event_type: str, subject: str, duration_sec: int = 0) -> None:
        if self.store is None:
            return
        try:
            self.store.enqueue_event(
                event_type=event_type,
                subject=subject,
                duration_sec=duration_sec,
                policy_id=self._policy_id,
            )
        except Exception as exc:
            logger.warning("Không ghi được sự kiện %s/%s: %s", event_type, subject, exc)

    def _notify(self, payload: dict[str, Any]) -> None:
        if self._on_notification is None:
            return
        try:
            self._on_notification(payload)
        except Exception as exc:
            logger.warning("Callback thông báo TimeEnforcer lỗi: %s", exc)

    def _roll_date_if_needed(self, local_dt: datetime) -> None:
        new_key = local_dt.date().isoformat()
        if new_key == self._date_key:
            return
        self._persist_state(force=True)
        self._date_key = new_key
        self._used_sec = 0.0
        self._bonus_sec = 0.0
        self._app_group_used = {}
        self._warnings_sent = set()
        self._grace_started_mono = None
        if self._lock_source == "quota":
            self._locked = False
            self._lock_source = "none"
            self._lock_reason = ""
        self._load_state_for_date(new_key)

    def update_policy(self, rules: dict[str, Any], policy_id: int | None = None) -> None:
        with self._lock:
            self._policy_rules = dict(rules or default_policy_rules())
            if policy_id is not None:
                self._policy_id = policy_id

    def daily_limit_sec(self, local_dt: datetime | None = None) -> float:
        """Tính hạn mức ngày (giây) theo ngày thường (Mon-Fri) hoặc cuối tuần (Sat-Sun)."""
        dt = local_dt or self._local_now_fn()
        if dt.weekday() >= 5:
            minutes = int(self._policy_rules.get("weekend_quota_minutes", 120))
        else:
            minutes = int(self._policy_rules.get("weekday_quota_minutes", 90))
        return float(max(60, minutes * 60))

    def is_within_schedule(self, local_dt: datetime | None = None) -> bool:
        """Kiểm tra thời điểm hiện tại có nằm trong khung cho phép của ma trận 7x48 hay không."""
        dt = local_dt or self._local_now_fn()
        matrix = self._policy_rules.get("weekly_schedule")
        if not isinstance(matrix, list) or len(matrix) != 7:
            return True
        row = matrix[dt.weekday()]
        if not isinstance(row, list) or len(row) != 48:
            return True
        slot = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
        return int(row[slot]) == 1

    def today_allowed_windows(self, local_dt: datetime | None = None) -> list[str]:
        """Chuyển hàng lịch 48 ô (mỗi ô 30 phút) của hôm nay thành danh sách khung giờ dễ đọc."""
        dt = local_dt or self._local_now_fn()
        matrix = self._policy_rules.get("weekly_schedule")
        if not isinstance(matrix, list) or len(matrix) != 7:
            return ["00:00 - 24:00"]
        row = matrix[dt.weekday()]
        if not isinstance(row, list) or len(row) != 48:
            return ["00:00 - 24:00"]

        windows: list[str] = []
        start_slot: int | None = None

        def _fmt_slot(slot_idx: int) -> str:
            total_min = slot_idx * 30
            hh, mm = divmod(total_min, 60)
            return f"{hh:02d}:{mm:02d}"

        for idx, val in enumerate(row):
            allowed = int(val) == 1
            if allowed and start_slot is None:
                start_slot = idx
            elif not allowed and start_slot is not None:
                windows.append(f"{_fmt_slot(start_slot)} - {_fmt_slot(idx)}")
                start_slot = None
        if start_slot is not None:
            windows.append(f"{_fmt_slot(start_slot)} - 24:00")
        return windows

    def _engage_lock(
        self,
        source: str,
        reason: str,
        event_subject: str,
        *,
        force_lock: bool = False,
    ) -> None:
        already_same = self._locked and self._lock_source == source
        self._locked = True
        self._lock_source = source
        self._lock_reason = reason
        if not already_same:
            self._last_lock_call_mono = float(self._monotonic_fn())
            try:
                self._lock_fn()
            except Exception as exc:
                logger.warning("lock_fn thất bại (%s): %s", source, exc)
            self._emit_event("locked", event_subject)
            self._notify(
                {
                    "type": "locked",
                    "source": source,
                    "subject": event_subject,
                    "reason": reason,
                    "rule_author": self._rule_author(),
                    "nt6_os_emergency_preserved": True,
                    "ts": _utc_now().isoformat(),
                }
            )
        elif force_lock:
            self._last_lock_call_mono = float(self._monotonic_fn())
            try:
                self._lock_fn()
            except Exception as exc:
                logger.warning("lock_fn thất bại (%s): %s", source, exc)

    def _clear_lock(self) -> None:
        self._locked = False
        self._lock_source = "none"
        self._lock_reason = ""
        self._last_lock_call_mono = -9999.0

    def _enforce_active_lock_if_unlocked(self, now_mono: float) -> None:
        """Khóa lại nếu phiên người dùng đã mở khóa trong khi trạng thái vẫn đang bị khóa."""
        if not self._locked:
            return
        _, sess_locked = self._sample_activity(now_mono)
        if not sess_locked and (now_mono - self._last_lock_call_mono) >= self._relock_cooldown_sec:
            self._last_lock_call_mono = now_mono
            try:
                self._lock_fn()
            except Exception as exc:
                logger.warning("lock_fn khóa lại thất bại (%s): %s", self._lock_source, exc)

    def trigger_manual_lock(self, reason: str = "Phụ huynh yêu cầu khóa máy ngay.") -> None:
        with self._lock:
            self._engage_lock("manual", reason, "parent_lock_now", force_lock=True)

    def trigger_unlock(self) -> None:
        with self._lock:
            self._clear_lock()
            self._grace_started_mono = None
            self._emit_event("override_granted", "parent_unlock")
            self._notify(
                {
                    "type": "override_granted",
                    "subject": "parent_unlock",
                    "reason": "Phụ huynh đã mở khóa phiên sử dụng.",
                    "rule_author": self._rule_author(),
                    "ts": _utc_now().isoformat(),
                }
            )

    def add_bonus_minutes(self, minutes: int = 15, reason: str = "Phụ huynh cộng thêm giờ.") -> float:
        added_sec = max(0.0, float(int(minutes) * 60))
        with self._lock:
            self._bonus_sec += added_sec
            self._grace_started_mono = None
            if self._lock_source == "quota":
                self._clear_lock()
            self._persist_state(force=True)
            self._emit_event("override_granted", f"add_{int(minutes)}m", int(added_sec))
            self._notify(
                {
                    "type": "override_granted",
                    "subject": f"add_{int(minutes)}m",
                    "minutes_added": int(minutes),
                    "reason": reason,
                    "rule_author": self._rule_author(),
                    "ts": _utc_now().isoformat(),
                }
            )
            return self._bonus_sec

    def set_offline_expired(self, expired: bool, reason: str = "") -> None:
        with self._lock:
            self._offline_expired = bool(expired)
            self._offline_expired_reason = reason or (
                "Thiết bị mất kết nối máy chủ quá hạn (fail-closed)."
            )
            if self._offline_expired:
                self._engage_lock("offline_expired", self._offline_expired_reason, "offline_expired")
            elif self._lock_source == "offline_expired":
                self._clear_lock()

    def reset_local_data(self) -> None:
        """Xóa sạch trạng thái RAM (dùng khi nhận lệnh wipe_local_data)."""
        with self._lock:
            self._used_sec = 0.0
            self._bonus_sec = 0.0
            self._app_group_used = {}
            self._warnings_sent = set()
            self._grace_started_mono = None
            self._last_tick_mono = float(self._monotonic_fn())
            self._last_persist_mono = self._last_tick_mono
            self._clear_lock()

    def tick(self) -> dict[str, Any]:
        """Thực thi 1 nhịp đếm thời gian và kiểm tra lịch 7x48 / quota."""
        with self._lock:
            now_mono = float(self._monotonic_fn())
            delta_sec = max(0.0, now_mono - self._last_tick_mono)
            self._last_tick_mono = now_mono

            wall_local = self._local_now_fn()
            self._check_clock_tampering(now_mono, delta_sec, wall_local)
            # Dùng giờ tin cậy (neo giờ server + monotonic) để chống lùi đồng hồ đổi ngày/lịch
            local_dt = (
                self.get_trusted_local_now()
                if self._server_time_anchor_utc is not None
                else wall_local
            )
            self._roll_date_if_needed(local_dt)

            if self._offline_expired:
                self._engage_lock(
                    "offline_expired",
                    self._offline_expired_reason,
                    "offline_expired",
                )
                self._enforce_active_lock_if_unlocked(now_mono)
                return self.get_status(local_dt=local_dt)

            within_schedule = self.is_within_schedule(local_dt)
            if not within_schedule:
                self._engage_lock(
                    "schedule",
                    "Ngoài khung giờ cho phép theo lịch tuần 7x48.",
                    "outside_schedule",
                )
                self._enforce_active_lock_if_unlocked(now_mono)
                return self.get_status(local_dt=local_dt)

            if self._lock_source == "schedule":
                self._clear_lock()

            if self._lock_source == "manual":
                self._enforce_active_lock_if_unlocked(now_mono)
                return self.get_status(local_dt=local_dt)

            idle_sec, sess_locked = self._sample_activity(now_mono)
            idle_limit = self._idle_threshold_sec()
            is_counting = (not self._locked) and (not sess_locked) and (idle_sec < idle_limit)

            total_limit = self.daily_limit_sec(local_dt) + self._bonus_sec
            if is_counting and delta_sec > 0.0:
                if self._grace_started_mono is None:
                    self._used_sec += delta_sec
                else:
                    # Giữ trần _used_sec ở total_limit trong suốt khoảng ân hạn 60s
                    # để nếu phụ huynh gửi add_15m thì trẻ nhận trọn 900 giây.
                    self._used_sec = min(self._used_sec, total_limit)
                self._persist_state(force=False)

            remaining = max(0.0, total_limit - self._used_sec)

            # Cảnh báo các mốc 10, 5, 1 phút (chỉ phát nếu tổng hạn mức > mốc * 60)
            if not self._locked and remaining > 0.0:
                for mark in self._warning_thresholds_min():
                    if total_limit <= mark * 60:
                        continue
                    if remaining <= mark * 60 and mark not in self._warnings_sent:
                        self._warnings_sent.add(mark)
                        self._persist_state(force=True)
                        self._emit_event("quota_warning", f"remaining_{mark}m", int(remaining))
                        self._notify(
                            {
                                "type": "quota_warning",
                                "subject": f"remaining_{mark}m",
                                "minutes_remaining": mark,
                                "remaining_sec": round(remaining, 2),
                                "reason": f"Còn khoảng {mark} phút sử dụng máy tính trong ngày.",
                                "rule_author": self._rule_author(),
                                "nt6_os_emergency_preserved": True,
                                "ts": _utc_now().isoformat(),
                            }
                        )

            if self._used_sec >= total_limit:
                self._used_sec = min(self._used_sec, total_limit)
                grace_sec = self._grace_period_sec()
                if grace_sec <= 0.0:
                    self._grace_started_mono = None
                    self._engage_lock(
                        "quota",
                        "Đã sử dụng hết hạn mức thời gian trong ngày.",
                        "quota_exceeded",
                    )
                    self._persist_state(force=True)
                elif self._grace_started_mono is None:
                    self._grace_started_mono = now_mono
                    self._persist_state(force=True)
                    self._emit_event("quota_warning", "grace_period_started", int(grace_sec))
                    self._notify(
                        {
                            "type": "grace_period",
                            "subject": "grace_period_started",
                            "grace_remaining_sec": round(grace_sec, 1),
                            "reason": (
                                f"Đã hết giờ sử dụng hôm nay. Em có {int(grace_sec)} giây "
                                "ân hạn để lưu bài trước khi khóa màn hình."
                            ),
                            "rule_author": self._rule_author(),
                            "nt6_os_emergency_preserved": True,
                            "ts": _utc_now().isoformat(),
                        }
                    )
                else:
                    grace_elapsed = now_mono - self._grace_started_mono
                    if grace_elapsed >= grace_sec:
                        self._grace_started_mono = None
                        self._engage_lock(
                            "quota",
                            "Đã hết hạn mức ngày và kết thúc khoảng ân hạn 60 giây.",
                            "quota_exceeded",
                        )
                        self._persist_state(force=True)
                if self._locked and self._lock_source == "quota":
                    self._enforce_active_lock_if_unlocked(now_mono)
            else:
                self._grace_started_mono = None
                if self._lock_source == "quota":
                    self._clear_lock()

            return self.get_status(local_dt=local_dt)

    def get_status(self, local_dt: datetime | None = None) -> dict[str, Any]:
        with self._lock:
            dt = local_dt or self._local_now_fn()
            base_limit = self.daily_limit_sec(dt)
            total_limit = base_limit + self._bonus_sec
            remaining = max(0.0, total_limit - self._used_sec)
            idle_limit = self._idle_threshold_sec()
            is_idle = self._last_idle_sec >= idle_limit
            if self._locked or self._last_session_locked:
                activity_state = "locked"
            elif is_idle:
                activity_state = "idle"
            else:
                activity_state = "active"
            grace_remaining = 0.0
            in_grace = False
            if self._grace_started_mono is not None and not self._locked:
                in_grace = True
                grace_elapsed = max(0.0, float(self._monotonic_fn()) - self._grace_started_mono)
                grace_remaining = max(0.0, self._grace_period_sec() - grace_elapsed)
            return {
                "date_key": self._date_key,
                "used_sec": round(self._used_sec, 2),
                "base_limit_sec": base_limit,
                "bonus_sec": round(self._bonus_sec, 2),
                "limit_sec": total_limit,
                "remaining_sec": round(remaining, 2),
                "within_schedule": self.is_within_schedule(dt),
                "today_allowed_windows": self.today_allowed_windows(dt),
                "locked": self._locked,
                "lock_source": self._lock_source,
                "lock_reason": self._lock_reason,
                "in_grace_period": in_grace,
                "grace_remaining_sec": round(grace_remaining, 2),
                "warnings_sent": sorted(self._warnings_sent),
                "idle_sec": round(self._last_idle_sec, 2),
                "idle_threshold_sec": idle_limit,
                "is_idle": is_idle,
                "session_locked": self._last_session_locked,
                "activity_state": activity_state,
                "clock_tampering_detected": self._clock_tampering_detected,
                "clock_skew_sec": round(self._last_clock_skew_sec, 1),
                "app_groups": self.get_app_group_status(),
                "rule_author": self._rule_author(),
                "nt6_os_emergency_preserved": True,
            }
