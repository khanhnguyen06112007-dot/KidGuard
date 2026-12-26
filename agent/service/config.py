"""[N1.3] Cấu hình OGK-Agent và chính sách hết hạn khi mất kết nối N ngày.

Thiết kế:
- Hỗ trợ hai chế độ qua biến môi trường ``AGENT_EXPIRE_MODE`` (hoặc alias ``EXPIRE_MODE``):
  ``fail-closed`` (mặc định) và ``fail-open``.
- Ngưỡng số ngày mất mạng cấu hình qua ``AGENT_EXPIRE_DAYS`` (hoặc alias ``EXPIRE_DAYS``),
  mặc định ``N = 3`` ngày (khớp ``.env.example`` và ``server/config.py``).
- Đo thời lượng mất mạng bằng cách kết hợp đồng hồ tường và bộ đếm đơn điệu
  (``time.monotonic()``) lưu bền vững trong ``LocalStore`` để chống lùi đồng hồ Windows.
- Trong mọi tình huống kích hoạt chính sách hết hạn, danh sách miễn chặn vĩnh viễn NT6
  (Tổng đài 111, cổng trường học, cứu hộ và chức năng khẩn cấp của hệ điều hành)
  luôn được bảo toàn.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

VALID_EXPIRE_MODES: tuple[str, ...] = ("fail-closed", "fail-open")
DEFAULT_EXPIRE_MODE = "fail-closed"
DEFAULT_EXPIRE_DAYS = 3
CLOCK_ROLLBACK_THRESHOLD_SEC = 120.0

OFFLINE_EXPIRY_DEFENSE_RATIONALE: dict[str, Any] = {
    "default_choice": f"{DEFAULT_EXPIRE_MODE} sau N = {DEFAULT_EXPIRE_DAYS} ngày mất kết nối",
    "why_fail_closed": (
        "1) Chống né luật: ngăn hành vi cố tình rút dây mạng, tắt Wi-Fi hoặc chặn cổng "
        "OGK-Server để vô hiệu hóa F1/F2 vô thời hạn. "
        "2) Cân bằng tính sẵn sàng: ngưỡng N = 3 ngày đủ rộng cho sự cố mất Internet tạm thời "
        "hoặc bảo trì định kỳ; trong suốt khoảng < 3 ngày, Agent vẫn thực thi bình thường "
        "bản sao chính sách đã ký HMAC-SHA256 trong SQLite cache. "
        "3) An toàn nhân đạo (NT4 & NT6): khi kích hoạt fail-closed sau >= 3 ngày, Agent chỉ "
        "khóa phiên/tài nguyên bị hạn chế kèm thông báo giải thích minh bạch, tuyệt đối bảo "
        "toàn danh sách miễn chặn vĩnh viễn NT6 (Tổng đài 111, cổng trường học, cứu hộ và "
        "chức năng khẩn cấp của hệ điều hành)."
    ),
    "when_fail_open": (
        "Phụ huynh hoặc quản trị viên có thể chủ động chuyển sang AGENT_EXPIRE_MODE=fail-open "
        "(hoặc EXPIRE_MODE=fail-open) trong kịch bản ưu tiên tính sẵn sàng học tập ở khu vực "
        "mất mạng kéo dài > 3 ngày, đồng thời chấp nhận đánh đổi giảm độ chặt chống né luật."
    ),
    "anti_clock_rollback": (
        "Thời lượng mất mạng được tính bằng max(wall_elapsed_sec, offline_elapsed_sec), "
        "trong đó offline_elapsed_sec tích lũy bằng time.monotonic() trong LocalStore. Nhờ đó, "
        "lùi đồng hồ hệ thống Windows không thể kéo dài ngưỡng N ngày để né chính sách."
    ),
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _default_data_dir(env: Mapping[str, str]) -> Path:
    env_dir = (env.get("KIDGUARD_AGENT_DATA_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)
    if sys.platform == "win32":
        return Path(env.get("PROGRAMDATA") or r"C:\ProgramData") / "KidGuard"
    return Path.home() / ".kidguard-agent"


def normalize_expire_mode(mode: str | None) -> str:
    """Chuẩn hóa và kiểm tra chế độ hết hạn ngoại tuyến (fail-closed / fail-open)."""
    if mode is None:
        return DEFAULT_EXPIRE_MODE
    cleaned = str(mode).strip().lower()
    if not cleaned:
        return DEFAULT_EXPIRE_MODE
    if cleaned not in VALID_EXPIRE_MODES:
        raise ValueError(
            f"EXPIRE_MODE không hợp lệ: {mode!r}. "
            f"Chỉ chấp nhận một trong: {', '.join(VALID_EXPIRE_MODES)}."
        )
    return cleaned


def normalize_expire_days(days: int | str | None) -> int:
    """Chuẩn hóa và kiểm tra số ngày mất kết nối tối đa (bắt buộc >= 1)."""
    if days is None or (isinstance(days, str) and not days.strip()):
        return DEFAULT_EXPIRE_DAYS
    try:
        value = int(str(days).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"EXPIRE_DAYS không hợp lệ: {days!r}. Phải là số nguyên >= 1.") from exc
    if value < 1:
        raise ValueError(f"EXPIRE_DAYS phải >= 1, nhận được: {value}.")
    return value


def _load_env_file(env_file: Path | None) -> dict[str, str]:
    """Đọc file .env đơn giản (không phụ thuộc thư viện ngoài, không ghi đè os.environ)."""
    if env_file is None:
        return {}
    path = Path(env_file)
    if not path.is_file():
        return {}

    parsed: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        parsed[key] = value
    return parsed


def _parse_int(raw: str | None, default: int, minimum: int = 1) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Giá trị số nguyên không hợp lệ: {raw!r}.") from exc
    if val < minimum:
        raise ValueError(f"Giá trị phải >= {minimum}, nhận được: {val}.")
    return val


def describe_expire_mode(
    expire_mode: str = DEFAULT_EXPIRE_MODE,
    expire_days: int = DEFAULT_EXPIRE_DAYS,
) -> dict[str, Any]:
    """Trả về mô tả ngắn gọn và lập luận bảo vệ cho cấu hình hết hạn ngoại tuyến."""
    mode = normalize_expire_mode(expire_mode)
    days = normalize_expire_days(expire_days)
    behavior = (
        "Khóa phiên/tài nguyên bị hạn chế và giữ thông báo minh bạch (NT4), "
        "bảo toàn danh sách miễn chặn NT6."
        if mode == "fail-closed"
        else "Tạm nới lỏng giới hạn để ưu tiên tính sẵn sàng học tập khi mất mạng kéo dài, "
        "vẫn bảo toàn nguyên tắc NT6."
    )
    return {
        "expire_mode": mode,
        "expire_days": days,
        "threshold_sec": float(days * 86400),
        "behavior_when_expired": behavior,
        "nt6_exempt_preserved": True,
        "defense_rationale": dict(OFFLINE_EXPIRY_DEFENSE_RATIONALE),
    }


@dataclass(frozen=True)
class AgentConfig:
    """Cấu hình vận hành cho OGK-Agent Windows Service."""

    data_dir: Path
    server_url: str
    pinning_path: Path
    server_cert_sha256: str
    policy_hmac_secret: str
    expire_mode: str = DEFAULT_EXPIRE_MODE
    expire_days: int = DEFAULT_EXPIRE_DAYS
    heartbeat_interval_sec: int = 60
    dns_host: str = "127.0.0.1"
    dns_port: int = 53
    upstream_dns: str = "8.8.8.8"
    ipc_host: str = "127.0.0.1"
    ipc_port: int = 18765

    def __post_init__(self) -> None:
        object.__setattr__(self, "expire_mode", normalize_expire_mode(self.expire_mode))
        object.__setattr__(self, "expire_days", normalize_expire_days(self.expire_days))
        if int(self.heartbeat_interval_sec) < 5:
            raise ValueError(
                f"heartbeat_interval_sec phải >= 5, nhận được: {self.heartbeat_interval_sec}."
            )

    @classmethod
    def from_env(
        cls,
        env_file: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> AgentConfig:
        """Tạo AgentConfig theo thứ tự ưu tiên: environ > env_file > mặc định.

        Khi cả ``env_file`` và ``environ`` đều là ``None``, tự đọc ``REPO_ROOT/.env``
        nếu tồn tại. Khi truyền ``env_file=None, environ={}``, cấu hình hoàn toàn cô lập
        và trả về các giá trị mặc định.
        """
        target_env_file = (
            env_file
            if env_file is not None
            else (REPO_ROOT / ".env" if environ is None else None)
        )
        file_values = _load_env_file(target_env_file)
        active_env = os.environ if environ is None else environ

        merged: dict[str, str] = dict(file_values)
        for k, v in active_env.items():
            merged[k] = str(v)

        def get_first(*keys: str, default: str = "") -> str:
            for key in keys:
                val = merged.get(key)
                if val is not None and str(val).strip() != "":
                    return str(val).strip()
            return default

        server_port = get_first("SERVER_PORT", default="8443")
        server_url = get_first("OGK_SERVER_URL", default=f"https://127.0.0.1:{server_port}").rstrip(
            "/"
        )
        pinning_raw = get_first("OGK_PINNING_PATH", default="")
        pinning_path = Path(pinning_raw) if pinning_raw else REPO_ROOT / "certs" / "pinning.json"

        raw_mode = get_first("AGENT_EXPIRE_MODE", "EXPIRE_MODE", default=DEFAULT_EXPIRE_MODE)
        raw_days = get_first("AGENT_EXPIRE_DAYS", "EXPIRE_DAYS", default=str(DEFAULT_EXPIRE_DAYS))

        return cls(
            data_dir=_default_data_dir(merged),
            server_url=server_url,
            pinning_path=pinning_path,
            server_cert_sha256=get_first("TLS_SERVER_CERT_SHA256", default="").lower(),
            policy_hmac_secret=get_first("POLICY_HMAC_SECRET", default=""),
            expire_mode=normalize_expire_mode(raw_mode),
            expire_days=normalize_expire_days(raw_days),
            heartbeat_interval_sec=_parse_int(
                get_first("AGENT_HEARTBEAT_INTERVAL_SEC", default="60"),
                default=60,
                minimum=5,
            ),
            dns_host=get_first("OGK_DNS_HOST", default="127.0.0.1"),
            dns_port=_parse_int(get_first("OGK_DNS_PORT", default="53"), default=53, minimum=1),
            upstream_dns=get_first("OGK_UPSTREAM_DNS", default="8.8.8.8"),
            ipc_host=get_first("OGK_IPC_HOST", default="127.0.0.1"),
            ipc_port=_parse_int(
                get_first("OGK_IPC_PORT", default="18765"),
                default=18765,
                minimum=1,
            ),
        )


@dataclass(frozen=True)
class OfflineExpiryStatus:
    """Kết quả đánh giá chính sách hết hạn khi OGK-Agent mất kết nối máy chủ."""

    expire_mode: str
    expire_days: int
    threshold_sec: float
    has_ever_synced: bool
    last_online_at: str | None
    wall_elapsed_sec: float
    monotonic_elapsed_sec: float
    offline_seconds: float
    remaining_sec: float
    expired: bool
    action: str
    should_lock: bool
    bypass_restrictions: bool
    nt6_exempt_preserved: bool
    clock_rollback_suspected: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "expire_mode": self.expire_mode,
            "expire_days": self.expire_days,
            "threshold_sec": self.threshold_sec,
            "has_ever_synced": self.has_ever_synced,
            "last_online_at": self.last_online_at,
            "wall_elapsed_sec": self.wall_elapsed_sec,
            "monotonic_elapsed_sec": self.monotonic_elapsed_sec,
            "offline_seconds": self.offline_seconds,
            "remaining_sec": self.remaining_sec,
            "expired": self.expired,
            "action": self.action,
            "should_lock": self.should_lock,
            "bypass_restrictions": self.bypass_restrictions,
            "nt6_exempt_preserved": self.nt6_exempt_preserved,
            "clock_rollback_suspected": self.clock_rollback_suspected,
            "reason": self.reason,
        }


def evaluate_offline_expiry(
    last_online_at: datetime | None,
    offline_elapsed_sec: float = 0.0,
    expire_mode: str = DEFAULT_EXPIRE_MODE,
    expire_days: int = DEFAULT_EXPIRE_DAYS,
    now: datetime | None = None,
) -> OfflineExpiryStatus:
    """Đánh giá trạng thái hết hạn ngoại tuyến theo EXPIRE_MODE và ngưỡng N ngày."""
    mode = normalize_expire_mode(expire_mode)
    days = normalize_expire_days(expire_days)
    threshold_sec = float(days * 86400)
    mono_elapsed = max(0.0, float(offline_elapsed_sec))

    if last_online_at is None and mono_elapsed <= 0.0:
        return OfflineExpiryStatus(
            expire_mode=mode,
            expire_days=days,
            threshold_sec=threshold_sec,
            has_ever_synced=False,
            last_online_at=None,
            wall_elapsed_sec=0.0,
            monotonic_elapsed_sec=0.0,
            offline_seconds=0.0,
            remaining_sec=threshold_sec,
            expired=False,
            action="enforce_cached_policy",
            should_lock=False,
            bypass_restrictions=False,
            nt6_exempt_preserved=True,
            clock_rollback_suspected=False,
            reason=(
                "Chưa có mốc đồng bộ server nào; tiếp tục áp dụng chính sách cục bộ "
                "và bảo toàn miễn chặn khẩn cấp NT6."
            ),
        )

    ref_now = _ensure_utc(now or _utcnow())
    last_online_utc = _ensure_utc(last_online_at) if last_online_at is not None else None
    wall_elapsed_sec = (
        (ref_now - last_online_utc).total_seconds() if last_online_utc is not None else 0.0
    )
    clock_rollback_suspected = (
        last_online_utc is not None and wall_elapsed_sec < -CLOCK_ROLLBACK_THRESHOLD_SEC
    )

    offline_seconds = max(0.0, wall_elapsed_sec, mono_elapsed)
    remaining_sec = max(0.0, threshold_sec - offline_seconds)
    expired = offline_seconds >= threshold_sec

    if not expired:
        reason = (
            f"Đang ngoại tuyến {offline_seconds / 86400:.2f}/{days} ngày. "
            "Tiếp tục áp dụng bản sao chính sách đã ký HMAC-SHA256 trong bộ nhớ đệm."
        )
        if clock_rollback_suspected:
            reason += " Phát hiện nghi vấn lùi đồng hồ hệ thống; đã dùng bộ đếm đơn điệu để bảo vệ."
        return OfflineExpiryStatus(
            expire_mode=mode,
            expire_days=days,
            threshold_sec=threshold_sec,
            has_ever_synced=True,
            last_online_at=last_online_utc.isoformat() if last_online_utc else None,
            wall_elapsed_sec=wall_elapsed_sec,
            monotonic_elapsed_sec=mono_elapsed,
            offline_seconds=offline_seconds,
            remaining_sec=remaining_sec,
            expired=False,
            action="enforce_cached_policy",
            should_lock=False,
            bypass_restrictions=False,
            nt6_exempt_preserved=True,
            clock_rollback_suspected=clock_rollback_suspected,
            reason=reason,
        )

    if mode == "fail-closed":
        reason = (
            f"Thiết bị mất kết nối OGK-Server quá {days} ngày "
            f"({offline_seconds / 86400:.2f} ngày). Áp dụng chế độ fail-closed: "
            "tạm khóa phiên và hạn chế truy cập cho tới khi đồng bộ lại "
            "(vẫn giữ nguyên Tổng đài 111, cổng trường học và chức năng khẩn cấp NT6)."
        )
        if clock_rollback_suspected:
            reason += " Đã phát hiện nghi vấn lùi đồng hồ hệ thống nhưng bộ đếm đơn điệu vẫn ghi nhận hết hạn."
        return OfflineExpiryStatus(
            expire_mode=mode,
            expire_days=days,
            threshold_sec=threshold_sec,
            has_ever_synced=True,
            last_online_at=last_online_utc.isoformat() if last_online_utc else None,
            wall_elapsed_sec=wall_elapsed_sec,
            monotonic_elapsed_sec=mono_elapsed,
            offline_seconds=offline_seconds,
            remaining_sec=0.0,
            expired=True,
            action="lock_fail_closed",
            should_lock=True,
            bypass_restrictions=False,
            nt6_exempt_preserved=True,
            clock_rollback_suspected=clock_rollback_suspected,
            reason=reason,
        )

    reason = (
        f"Thiết bị mất kết nối OGK-Server quá {days} ngày "
        f"({offline_seconds / 86400:.2f} ngày). Áp dụng chế độ fail-open: "
        "tạm nới lỏng hạn chế để không gián đoạn việc học tập "
        "(vẫn giữ nguyên bảo vệ khẩn cấp NT6)."
    )
    if clock_rollback_suspected:
        reason += " Phát hiện nghi vấn lùi đồng hồ hệ thống; đã dùng bộ đếm đơn điệu để bảo vệ."
    return OfflineExpiryStatus(
        expire_mode=mode,
        expire_days=days,
        threshold_sec=threshold_sec,
        has_ever_synced=True,
        last_online_at=last_online_utc.isoformat() if last_online_utc else None,
        wall_elapsed_sec=wall_elapsed_sec,
        monotonic_elapsed_sec=mono_elapsed,
        offline_seconds=offline_seconds,
        remaining_sec=0.0,
        expired=True,
        action="allow_fail_open",
        should_lock=False,
        bypass_restrictions=True,
        nt6_exempt_preserved=True,
        clock_rollback_suspected=clock_rollback_suspected,
        reason=reason,
    )


class OfflineExpiryMonitor:
    """Theo dõi thời lượng mất kết nối bền vững dựa trên LocalStore và đồng hồ đơn điệu."""

    def __init__(
        self,
        store: Any,
        expire_mode: str = DEFAULT_EXPIRE_MODE,
        expire_days: int = DEFAULT_EXPIRE_DAYS,
        monotonic_fn: Callable[[], float] = time.monotonic,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self.expire_mode = normalize_expire_mode(expire_mode)
        self.expire_days = normalize_expire_days(expire_days)
        self._monotonic_fn = monotonic_fn
        self._now_fn = now_fn or _utcnow
        self._lock = threading.RLock()
        self._last_mono = float(self._monotonic_fn())

    def mark_online(self, server_time: datetime | None = None) -> OfflineExpiryStatus:
        """Ghi nhận vừa liên lạc thành công với OGK-Server và reset bộ đếm ngoại tuyến."""
        ref = _ensure_utc(server_time or self._now_fn())
        with self._lock:
            self.store.record_server_contact(ref)
            self._last_mono = float(self._monotonic_fn())
            return self.evaluate(now=ref)

    def tick_offline(self) -> OfflineExpiryStatus:
        """Cộng dồn thời gian trôi qua bằng đồng hồ đơn điệu và đánh giá lại ngưỡng N ngày."""
        with self._lock:
            now_mono = float(self._monotonic_fn())
            delta = max(0.0, now_mono - self._last_mono)
            self._last_mono = now_mono

            state = self.store.get_offline_tracking_state()
            if state["last_online_at"] is not None and delta > 0.0:
                self.store.accumulate_offline_elapsed(delta)
            return self.evaluate()

    def evaluate(self, now: datetime | None = None) -> OfflineExpiryStatus:
        """Đánh giá trạng thái hết hạn hiện tại từ dữ liệu đã lưu trong LocalStore."""
        state = self.store.get_offline_tracking_state()
        return evaluate_offline_expiry(
            last_online_at=state["last_online_at"],
            offline_elapsed_sec=state["offline_elapsed_sec"],
            expire_mode=self.expire_mode,
            expire_days=self.expire_days,
            now=now or self._now_fn(),
        )
