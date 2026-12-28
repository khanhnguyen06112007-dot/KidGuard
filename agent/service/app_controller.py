"""[N4.1–N4.2] F2: Giám sát tiến trình (psutil), SHA-256, chặn tiến trình & thông báo NT4.

- [N4.1] Đối chiếu đồng thời tên tiến trình và mã băm SHA-256 (cache theo mtime/size),
  bảo vệ tiến trình cốt lõi Windows (`CRITICAL_OS_PROCESSES`) và PID của chính Agent.
- [N4.2] Kết thúc tiến trình vi phạm, ghi sự kiện `app_start`/`app_stop`/`blocked_app`
  chuẩn tối giản NT2 (không lưu tiêu đề cửa sổ) và gửi thông báo giải thích minh bạch
  kèm lý do + người đặt luật (NT4).
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from agent.service.local_store import LocalStore

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def terminate_process(pid: int, timeout_sec: float = 1.5) -> bool:
    """Kết thúc tiến trình theo PID (terminate trước, quá timeout thì kill)."""
    try:
        proc = psutil.Process(int(pid))
        proc.terminate()
        try:
            proc.wait(timeout=max(0.1, float(timeout_sec)))
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=1.0)
        return True
    except psutil.NoSuchProcess:
        return True
    except (psutil.AccessDenied, OSError) as exc:
        logger.warning("Không thể kết thúc PID %s: %s", pid, exc)
        return False

CRITICAL_OS_PROCESSES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "lsm.exe",
        "svchost.exe",
        "winlogon.exe",
        "dwm.exe",
        "explorer.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "spoolsv.exe",
        "audiodg.exe",
        "ctfmon.exe",
        "searchindexer.exe",
        "securityhealthservice.exe",
        "msmpeng.exe",
        "pythonservice.exe",
    }
)

# Tiến trình nền Windows Shell / System / VirtualBox chỉ lọc khỏi telemetry F3 (vẫn bị chặn nếu phụ huynh khai báo)
IGNORED_TELEMETRY_PROCESSES: frozenset[str] = frozenset(
    {
        "vssvc.exe",
        "searchhost.exe",
        "searchprotocolhost.exe",
        "searchapp.exe",
        "runtimebroker.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "textinputhost.exe",
        "securityhealthsystray.exe",
        "smartscreen.exe",
        "msiexec.exe",
        "logonui.exe",
        "wmiprvse.exe",
        "conhost.exe",
        "dllhost.exe",
        "backgroundtaskhost.exe",
        "taskhost.exe",
        "ngentask.exe",
        "ucpdmgr.exe",
        "provtool.exe",
        "wuauclt.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "lsaiso.exe",
        "memory compression",
        "vboxservice.exe",
        "vboxtray.exe",
        "applicationframehost.exe",
        "lockapp.exe",
        "widgets.exe",
        "phoneexperiencehost.exe",
        "systemsettings.exe",
        "monotificationux.exe",
        "compkgsrv.exe",
        "msedgewebview2.exe",
        "aggregatorhost.exe",
        "crossdeviceresume.exe",
        "dataexchangehost.exe",
        "dashost.exe",
        "sppsvc.exe",
        "wudfhost.exe",
        "unsecapp.exe",
        "werfault.exe",
        "consent.exe",
        "wlanext.exe",
        "upfc.exe",
        "usocoreworker.exe",
        "mousocoreworker.exe",
        "silcollector.exe",
        "tabtip.exe",
        "crashpad_handler.exe",
        "openconsole.exe",
        "shellhost.exe",
        "memcompression",
        "nissrv.exe",
        "microsoftedgeupdate.exe",
    }
)


def compute_file_sha256(
    exe_path: Path | str | None,
    *,
    cache: dict[str, tuple[int, int, str]] | None = None,
) -> str | None:
    """Tính mã băm SHA-256 hex chữ thường của tệp thực thi (đọc khối 64KB, hỗ trợ cache)."""
    if not exe_path:
        return None
    try:
        path = Path(exe_path)
        st = path.stat()
        if not path.is_file():
            return None
        cache_key = str(path).lower()
        if cache is not None:
            hit = cache.get(cache_key)
            if hit is not None and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
                return hit[2]

        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        hex_digest = digest.hexdigest().lower()
        if cache is not None:
            cache[cache_key] = (st.st_mtime_ns, st.st_size, hex_digest)
        return hex_digest
    except (OSError, PermissionError):
        return None


@dataclass(frozen=True)
class ProcessDecision:
    """Kết quả đánh giá một tiến trình theo chính sách ứng dụng (F2)."""

    pid: int | None
    name: str
    exe_path: str | None
    sha256: str | None
    allowed: bool
    matched_by: str | None
    matched_rule: str | None
    reason: str
    rule_author: str


def _normalize_rule_entries(entries: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not isinstance(entries, list):
        return out
    for raw in entries:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip().lower()
        sha = str(raw.get("sha256") or "").strip().lower()
        reason = str(raw.get("reason") or "").strip()
        if name or sha:
            out.append({"name": name, "sha256": sha, "reason": reason})
    return out


class AppController:
    """Bộ kiểm soát ứng dụng theo tên tiến trình và mã băm SHA-256 (F2)."""

    def __init__(
        self,
        policy_rules: dict[str, Any] | None = None,
        policy_id: int | None = None,
        store: LocalStore | None = None,
        on_notification: Callable[[dict[str, Any]], None] | None = None,
        terminate_fn: Callable[[int], bool] | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock = threading.RLock()
        self._policy_id = policy_id
        self.store = store
        self._on_notification = on_notification
        self._terminate_fn = terminate_fn or terminate_process
        self._monotonic_fn = monotonic_fn
        self._mode: str = "blocklist"
        self._blocked_rules: list[dict[str, str]] = []
        self._allowed_rules: list[dict[str, str]] = []
        self._rule_author: str = "Phụ huynh"
        self._sha_cache: dict[str, tuple[int, int, str]] = {}
        self._own_pid: int = os.getpid()
        self._active_apps: dict[str, float] = {}
        self._last_block_notify_mono: dict[str, float] = {}
        if policy_rules is not None:
            self.update_policy(policy_rules, policy_id=policy_id)

    def _emit_event(self, event_type: str, subject: str, duration_sec: int = 0) -> None:
        if self.store is None:
            return
        clean_subj = str(subject or "").strip()
        if (
            not clean_subj
            or " - " in clean_subj
            or any(tok in clean_subj for tok in ("/", "\\", "://", "?", "#", "&", "="))
        ):
            return
        try:
            self.store.enqueue_event(
                event_type=event_type,
                subject=clean_subj[:120],
                duration_sec=max(0, min(86400, int(duration_sec))),
                policy_id=self._policy_id,
            )
        except Exception as exc:
            logger.warning("Không ghi được sự kiện %s/%s: %s", event_type, clean_subj, exc)

    def _notify(self, payload: dict[str, Any]) -> None:
        if self._on_notification is None:
            return
        try:
            self._on_notification(payload)
        except Exception as exc:
            logger.warning("Callback thông báo AppController lỗi: %s", exc)

    def update_policy(self, policy_rules: dict[str, Any], policy_id: int | None = None) -> None:
        with self._lock:
            if policy_id is not None:
                self._policy_id = policy_id
            author = str((policy_rules or {}).get("rule_author") or "").strip()
            self._rule_author = author or "Phụ huynh"
            app_rules = (policy_rules or {}).get("app_rules") or {}
            mode = str(app_rules.get("mode") or "blocklist").strip().lower()
            self._mode = mode if mode in ("blocklist", "allowlist") else "blocklist"
            self._blocked_rules = _normalize_rule_entries(app_rules.get("blocked_apps"))
            self._allowed_rules = _normalize_rule_entries(app_rules.get("allowed_apps"))

    def _match_entry(
        self,
        proc_name_lower: str,
        sha256: str | None,
        entries: list[dict[str, str]],
    ) -> tuple[str, dict[str, str]] | tuple[None, None]:
        # Ưu tiên đối chiếu SHA-256 trước để bắt cả trường hợp đổi tên tệp thực thi
        if sha256:
            for item in entries:
                if item["sha256"] and item["sha256"] == sha256:
                    return "sha256", item
        for item in entries:
            if item["name"] and item["name"] == proc_name_lower:
                return "name", item
        return None, None

    def inspect_process(
        self,
        name: str,
        exe_path: str | Path | None = None,
        pid: int | None = None,
        exceeded_groups: dict[str, dict[str, Any]] | None = None,
    ) -> ProcessDecision:
        """Đánh giá một tiến trình có được phép chạy hay không."""
        clean_name = str(name or "").strip()
        name_lower = clean_name.lower()
        exe_str = str(exe_path) if exe_path else None

        with self._lock:
            rule_author = self._rule_author
            if pid is not None and int(pid) == self._own_pid:
                return ProcessDecision(
                    pid=pid,
                    name=clean_name,
                    exe_path=exe_str,
                    sha256=None,
                    allowed=True,
                    matched_by="self",
                    matched_rule=None,
                    reason="Tiến trình của OGK-Agent được bảo vệ.",
                    rule_author=rule_author,
                )
            if name_lower in CRITICAL_OS_PROCESSES:
                return ProcessDecision(
                    pid=pid,
                    name=clean_name,
                    exe_path=exe_str,
                    sha256=None,
                    allowed=True,
                    matched_by="os_protected",
                    matched_rule=None,
                    reason="Tiến trình cốt lõi của hệ điều hành được bảo vệ.",
                    rule_author=rule_author,
                )

            # Chỉ tính SHA-256 khi có luật khai báo sha256 hoặc chế độ allowlist để tối ưu hiệu năng
            need_sha = self._mode == "allowlist" or any(
                bool(r["sha256"]) for r in self._blocked_rules + self._allowed_rules
            )
            sha256 = (
                compute_file_sha256(exe_str, cache=self._sha_cache)
                if (exe_str and need_sha)
                else None
            )

            # 1) Kiểm tra danh sách chặn (tên hoặc SHA-256)
            matched_by, rule = self._match_entry(name_lower, sha256, self._blocked_rules)
            if matched_by is not None and rule is not None:
                rule_label = rule["name"] or (rule["sha256"][:12] + "...")
                default_reason = (
                    f"Ứng dụng khớp mã băm SHA-256 của mục bị chặn ({rule_label})."
                    if matched_by == "sha256"
                    else f"Ứng dụng '{clean_name}' nằm trong danh sách bị chặn."
                )
                return ProcessDecision(
                    pid=pid,
                    name=clean_name,
                    exe_path=exe_str,
                    sha256=sha256,
                    allowed=False,
                    matched_by=matched_by,
                    matched_rule=rule_label,
                    reason=rule["reason"] or default_reason,
                    rule_author=rule_author,
                )

            # 2) Kiểm tra ngân sách nhóm ứng dụng đã vượt hạn mức
            if exceeded_groups:
                for grp_name, info in exceeded_groups.items():
                    grp_apps = {str(a).strip().lower() for a in (info.get("apps") or [])}
                    if name_lower in grp_apps:
                        limit_min = (
                            int(round(float(info["limit_sec"]) / 60.0))
                            if info.get("limit_sec") is not None
                            else 0
                        )
                        return ProcessDecision(
                            pid=pid,
                            name=clean_name,
                            exe_path=exe_str,
                            sha256=sha256,
                            allowed=False,
                            matched_by="app_group_budget",
                            matched_rule=str(grp_name),
                            reason=(
                                f"Nhóm ứng dụng '{grp_name}' đã dùng hết ngân sách "
                                f"{limit_min} phút trong ngày."
                            ),
                            rule_author=rule_author,
                        )

            # 3) Chế độ allowlist
            if self._mode == "allowlist":
                allow_by, allow_rule = self._match_entry(name_lower, sha256, self._allowed_rules)
                if allow_by is None:
                    return ProcessDecision(
                        pid=pid,
                        name=clean_name,
                        exe_path=exe_str,
                        sha256=sha256,
                        allowed=False,
                        matched_by="allowlist_miss",
                        matched_rule="allowlist",
                        reason=f"Ứng dụng '{clean_name}' chưa nằm trong danh sách được phép.",
                        rule_author=rule_author,
                    )
                return ProcessDecision(
                    pid=pid,
                    name=clean_name,
                    exe_path=exe_str,
                    sha256=sha256,
                    allowed=True,
                    matched_by=allow_by,
                    matched_rule=allow_rule["name"] if allow_rule else None,
                    reason="Ứng dụng nằm trong danh sách cho phép.",
                    rule_author=rule_author,
                )

            return ProcessDecision(
                pid=pid,
                name=clean_name,
                exe_path=exe_str,
                sha256=sha256,
                allowed=True,
                matched_by=None,
                matched_rule=None,
                reason="",
                rule_author=rule_author,
            )

    def scan_processes(
        self,
        exceeded_groups: dict[str, dict[str, Any]] | None = None,
    ) -> list[ProcessDecision]:
        """Duyệt toàn bộ tiến trình đang chạy bằng psutil và trả danh sách quyết định."""
        decisions: list[ProcessDecision] = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                name = str(info.get("name") or "").strip()
                if not name:
                    continue
                decisions.append(
                    self.inspect_process(
                        name=name,
                        exe_path=info.get("exe"),
                        pid=int(info["pid"]) if info.get("pid") is not None else None,
                        exceeded_groups=exceeded_groups,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return decisions

    def enforce_once(
        self,
        exceeded_groups: dict[str, dict[str, Any]] | None = None,
        process_list: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Thực thi 1 vòng giám sát: kết thúc app bị chặn, ghi log NT2 và thông báo NT4."""
        if process_list is None:
            decisions = self.scan_processes(exceeded_groups=exceeded_groups)
        else:
            decisions = [
                self.inspect_process(
                    name=str(item.get("name") or ""),
                    exe_path=item.get("exe"),
                    pid=int(item["pid"]) if item.get("pid") is not None else None,
                    exceeded_groups=exceeded_groups,
                )
                for item in process_list
                if str(item.get("name") or "").strip()
            ]

        now_mono = float(self._monotonic_fn())
        seen_allowed: dict[str, str] = {}
        blocked_items: list[dict[str, Any]] = []

        for dec in decisions:
            if not dec.name:
                continue
            key = dec.name.lower()
            if dec.allowed:
                if dec.matched_by not in ("os_protected", "self") and key not in IGNORED_TELEMETRY_PROCESSES:
                    seen_allowed[key] = dec.name
                continue

            terminated = False
            if dec.pid is not None:
                terminated = bool(self._terminate_fn(dec.pid))

            self._emit_event("blocked_app", dec.name, 0)
            last_notif = self._last_block_notify_mono.get(key, -9999.0)
            if (now_mono - last_notif) >= 2.0:
                self._last_block_notify_mono[key] = now_mono
                notif = {
                    "type": "blocked_app",
                    "subject": dec.name,
                    "pid": dec.pid,
                    "matched_by": dec.matched_by,
                    "matched_rule": dec.matched_rule,
                    "reason": dec.reason,
                    "rule_author": dec.rule_author,
                    "terminated": terminated,
                    "ts": _utc_now().isoformat(),
                }
                self._notify(notif)
            blocked_items.append(
                {
                    "pid": dec.pid,
                    "name": dec.name,
                    "matched_by": dec.matched_by,
                    "matched_rule": dec.matched_rule,
                    "reason": dec.reason,
                    "rule_author": dec.rule_author,
                    "terminated": terminated,
                }
            )

        # Ghi nhận vòng đời app_start / app_stop (chỉ lưu tên ứng dụng, không lưu tiêu đề cửa sổ — NT2)
        with self._lock:
            for key, display_name in seen_allowed.items():
                if key not in self._active_apps:
                    self._active_apps[key] = now_mono
                    self._emit_event("app_start", display_name, 0)
            for key in list(self._active_apps.keys()):
                if key not in seen_allowed:
                    started = self._active_apps.pop(key)
                    dur = max(0, int(round(now_mono - started)))
                    self._emit_event("app_stop", key, dur)

        return {
            "active_app_names": sorted(seen_allowed.keys()),
            "blocked": blocked_items,
        }
