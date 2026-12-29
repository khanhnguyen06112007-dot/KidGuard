"""[D1] Client IPC cục bộ (HTTP 127.0.0.1 + Bearer token) và bộ điều phối Tray UI.

Tách riêng tầng giao tiếp IPC và xử lý trạng thái thuần Python (không phụ thuộc cứng
vào Tkinter/pystray lúc import) để dễ kiểm thử tự động trên cả Windows lẫn Linux.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from agent.service.config import AgentConfig
from agent.service.time_enforcer import get_system_idle_seconds, is_session_locked

logger = logging.getLogger("ogk_agent.tray.ipc")


class IPCClientError(RuntimeError):
    """Ném ra khi giao tiếp với LocalIPCServer thất bại hoặc bị từ chối."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def format_duration_vi(seconds: float | int | None) -> str:
    """Định dạng thời lượng (giây) thành chuỗi tiếng Việt thân thiện trẻ em."""
    total = max(0, int(round(float(seconds or 0))))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        if minutes > 0:
            return f"{hours} giờ {minutes} phút"
        return f"{hours} giờ"
    if minutes > 0:
        if secs > 0 and minutes < 5:
            return f"{minutes} phút {secs} giây"
        return f"{minutes} phút"
    return f"{secs} giây"


def format_notification_vi(notif: dict[str, Any]) -> dict[str, Any]:
    """Chuẩn hóa payload thông báo từ Service sang tiêu đề, nội dung & gợi ý hành động NT4."""
    ntype = str(notif.get("type") or "info")
    subject = str(notif.get("subject") or "").strip()
    reason = str(notif.get("reason") or "").strip()
    rule_author = str(notif.get("rule_author") or "Phụ huynh").strip() or "Phụ huynh"

    if ntype == "blocked_app":
        return {
            "kind": "block",
            "category": "app",
            "title": "Ứng dụng đang bị giới hạn",
            "subject": subject or "Ứng dụng",
            "reason": reason or f"Ứng dụng '{subject}' hiện chưa được phép sử dụng.",
            "rule_author": rule_author,
            "can_appeal": True,
            "raw": notif,
        }

    if ntype == "blocked_domain":
        domain_label = str(notif.get("second_level_domain") or notif.get("domain") or subject)
        return {
            "kind": "block",
            "category": "domain",
            "title": "Trang web đang bị giới hạn",
            "subject": domain_label or "Trang web",
            "reason": reason or f"Trang web '{domain_label}' nằm trong nhóm đang bị chặn.",
            "rule_author": rule_author,
            "can_appeal": True,
            "raw": notif,
        }

    if ntype == "quota_warning":
        mins = notif.get("minutes_remaining")
        title = (
            f"Còn {mins} phút sử dụng hôm nay"
            if mins is not None
            else "Nhắc nhở thời gian sử dụng"
        )
        return {
            "kind": "warning",
            "category": "time",
            "title": title,
            "subject": subject,
            "reason": reason or "Em hãy sắp xếp lưu lại bài học trước khi hết giờ nhé.",
            "rule_author": rule_author,
            "can_appeal": False,
            "raw": notif,
        }

    if ntype == "grace_period":
        grace_sec = int(round(float(notif.get("grace_remaining_sec") or 60)))
        return {
            "kind": "grace_period",
            "category": "time",
            "title": f"Ân hạn {grace_sec} giây để lưu bài",
            "subject": subject,
            "reason": (
                reason
                or f"Đã hết giờ hôm nay. Em có {grace_sec} giây để lưu bài trước khi khóa màn hình."
            ),
            "rule_author": rule_author,
            "grace_remaining_sec": grace_sec,
            "can_appeal": False,
            "raw": notif,
        }

    if ntype == "locked":
        return {
            "kind": "locked",
            "category": "time",
            "title": "Phiên sử dụng đang tạm khóa",
            "subject": subject,
            "reason": reason or "Máy đang ở ngoài khung giờ cho phép hoặc đã hết hạn mức ngày.",
            "rule_author": rule_author,
            "can_appeal": False,
            "raw": notif,
        }

    if ntype == "override_granted":
        mins = notif.get("minutes_added")
        title = f"Phụ huynh đã cộng thêm {mins} phút" if mins else "Phụ huynh đã mở khóa phiên"
        return {
            "kind": "positive",
            "category": "override",
            "title": title,
            "subject": subject,
            "reason": reason or "Em có thể tiếp tục sử dụng máy tính rồi nhé!",
            "rule_author": rule_author,
            "can_appeal": False,
            "raw": notif,
        }

    if ntype == "wipe_local_data":
        return {
            "kind": "info",
            "category": "privacy",
            "title": "Dữ liệu sử dụng đã được xóa sạch",
            "subject": subject,
            "reason": reason or "Phụ huynh đã yêu cầu xóa toàn bộ dữ liệu sử dụng của thiết bị.",
            "rule_author": rule_author,
            "can_appeal": False,
            "raw": notif,
        }

    if ntype == "service_stopping_f5":
        return {
            "kind": "warning",
            "category": "f5",
            "title": "OGK-Agent tự dừng để đảm bảo minh bạch (F5)",
            "subject": subject,
            "reason": reason or "Biểu tượng khay không hiển thị nên dịch vụ nền chủ động dừng.",
            "rule_author": rule_author,
            "can_appeal": False,
            "raw": notif,
        }

    return {
        "kind": "info",
        "category": "system",
        "title": "Thông báo từ KidGuard",
        "subject": subject,
        "reason": reason or "KidGuard đang hoạt động ở chế độ minh bạch (NT1).",
        "rule_author": rule_author,
        "can_appeal": False,
        "raw": notif,
    }


_AUDIT_ACTION_LABELS: dict[str, str] = {
    "policy.create_default": "Khởi tạo quy tắc mặc định",
    "policy.update": "Cập nhật thời gian / danh sách lọc",
    "policy.reset": "Đặt lại quy tắc mặc định theo độ tuổi",
    "policy.allow_from_request": "Cho phép trang/ứng dụng theo yêu cầu của em",
    "policy.version_deleted": "Xóa phiên bản quy tắc cũ",
    "command.lock_now": "Gửi lệnh khóa máy ngay",
    "command.unlock": "Gửi lệnh mở khóa phiên",
    "command.add_15m": "Cộng thêm thời gian sử dụng",
    "command.wipe_local_data": "Yêu cầu xóa dữ liệu cục bộ",
    "request.approved": "Duyệt yêu cầu của em",
    "request.rejected": "Từ chối yêu cầu của em",
    "device.enrolled": "Ghép đôi thiết bị mới",
    "device.revoked": "Gỡ/thu hồi thiết bị",
    "enrollment.code_created": "Tạo mã ghép đôi 8 ký tự",
    "child.create": "Tạo hồ sơ thành viên",
    "child.child_account_created": "Tạo tài khoản xem minh bạch cho em",
    "child.data_wiped": "Xóa toàn bộ dữ liệu hoạt động",
}


def format_audit_entry_vi(entry: dict[str, Any]) -> dict[str, str]:
    """Chuyển bản ghi audit kỹ thuật thành mô tả dễ hiểu cho trẻ (NT5)."""
    action = str(entry.get("action") or "")
    label = _AUDIT_ACTION_LABELS.get(action, action or "Thay đổi cấu hình")
    actor = str(entry.get("actor_email") or "Hệ thống").strip()
    created_at = str(entry.get("created_at") or "").replace("T", " ")[:19]

    summary_parts: list[str] = []
    old_val = entry.get("old_value")
    new_val = entry.get("new_value")

    if isinstance(new_val, dict):
        if "version" in new_val and isinstance(new_val.get("rules"), dict):
            rules = new_val["rules"]
            wd = rules.get("weekday_quota_minutes")
            we = rules.get("weekend_quota_minutes")
            summary_parts.append(f"Phiên bản v{new_val['version']}")
            if wd is not None and we is not None:
                summary_parts.append(f"Hạn mức: {wd}p ngày thường / {we}p cuối tuần")
            if new_val.get("note"):
                summary_parts.append(f"Ghi chú: {new_val['note']}")
        elif "status" in new_val and action.startswith("request."):
            st = "Đã duyệt" if new_val.get("status") == "approved" else "Từ chối"
            summary_parts.append(st)
            if new_val.get("subject"):
                summary_parts.append(f"Mục: {new_val['subject']}")
            if new_val.get("parent_note"):
                summary_parts.append(f"Lời nhắn: {new_val['parent_note']}")
        elif "command_type" in new_val:
            summary_parts.append(f"Lệnh: {new_val['command_type']}")
        elif "deleted_events" in new_val:
            summary_parts.append(f"Đã xóa {new_val['deleted_events']} sự kiện")

    if isinstance(old_val, dict) and "version" in old_val and isinstance(new_val, dict) and "version" in new_val:
        summary_parts.insert(0, f"Từ v{old_val['version']} → v{new_val['version']}")

    return {
        "time": created_at,
        "actor": actor,
        "action_label": label,
        "summary": " · ".join(summary_parts) if summary_parts else "Đã ghi nhận thay đổi.",
    }


class RequestFeedbackTracker:
    """Theo dõi danh sách yêu cầu của trẻ để phát hiện phản hồi mới từ phụ huynh (NT3)."""

    def __init__(self) -> None:
        self._known_status: dict[int, str] = {}
        self._initialized = False

    def ingest(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Trả về các yêu cầu vừa chuyển sang approved/rejected kể từ lần kiểm tra trước."""
        updates: list[dict[str, Any]] = []
        if not self._initialized:
            for item in items:
                req_id = item.get("id")
                if req_id is not None:
                    self._known_status[int(req_id)] = str(item.get("status") or "pending")
            self._initialized = True
            return updates

        for item in items:
            req_id = item.get("id")
            if req_id is None:
                continue
            rid = int(req_id)
            new_status = str(item.get("status") or "pending")
            prev_status = self._known_status.get(rid)
            self._known_status[rid] = new_status
            if new_status in ("approved", "rejected") and prev_status != new_status:
                updates.append(dict(item))
        return updates


class IPCClient:
    """HTTP Client loopback giao tiếp với LocalIPCServer của OGK-Agent Service."""

    def __init__(
        self,
        *,
        host: str | None = None,
        port: int | None = None,
        token: str | None = None,
        token_path: Path | None = None,
        timeout_sec: float = 4.0,
    ) -> None:
        cfg = AgentConfig.from_env()
        self.host = (host or cfg.ipc_host or "127.0.0.1").strip()
        self.port = int(port if port is not None else cfg.ipc_port)
        self.token_path = Path(token_path) if token_path is not None else (cfg.data_dir / "ipc_token.txt")
        self._explicit_token = str(token).strip() if token else ""
        self.timeout_sec = max(0.5, float(timeout_sec))
        self._req_lock = threading.RLock()
        self._client = httpx.Client(
            base_url=f"http://{self.host}:{self.port}",
            timeout=self.timeout_sec,
            trust_env=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> IPCClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def read_token(self) -> str:
        """Đọc Bearer token từ bộ nhớ hoặc tệp %ProgramData%\\KidGuard\\ipc_token.txt."""
        if self._explicit_token:
            return self._explicit_token
        if not self.token_path.is_file():
            raise IPCClientError(
                f"Chưa tìm thấy tệp IPC token tại {self.token_path}. "
                "Hãy đảm bảo dịch vụ OGK-Agent đang chạy."
            )
        try:
            tok = self.token_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise IPCClientError(
                f"Không đọc được tệp IPC token tại {self.token_path}: {exc}"
            ) from exc
        if len(tok) < 16:
            raise IPCClientError("Tệp IPC token không hợp lệ hoặc đang trống.")
        return tok

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        token = self.read_token()
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Authorization"] = f"Bearer {token}"
        try:
            with self._req_lock:
                resp = self._client.request(method, path, headers=headers, **kwargs)
        except Exception as exc:
            raise IPCClientError(
                f"Không kết nối được tới dịch vụ OGK-Agent ({self.host}:{self.port}): {exc}"
            ) from exc

        try:
            body = resp.json()
        except ValueError:
            body = {"detail": resp.text}

        if resp.status_code >= 400:
            detail = body.get("detail") if isinstance(body, dict) else str(body)
            raise IPCClientError(
                str(detail or f"Lỗi IPC HTTP {resp.status_code}"),
                status_code=resp.status_code,
            )
        return body if isinstance(body, dict) else {"data": body}

    def get_status(self) -> dict[str, Any]:
        return self._request("GET", "/ipc/status")

    def get_notifications(self, since_id: int = 0) -> list[dict[str, Any]]:
        data = self._request("GET", "/ipc/notifications", params={"since_id": max(0, int(since_id))})
        items = data.get("items")
        return list(items) if isinstance(items, list) else []

    def send_heartbeat(
        self,
        *,
        tray_visible: bool = True,
        pid: int | None = None,
        idle_sec: float | None = None,
        session_locked: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tray_visible": bool(tray_visible),
            "pid": int(pid if pid is not None else os.getpid()),
        }
        if idle_sec is not None:
            payload["idle_sec"] = max(0.0, float(idle_sec))
        if session_locked is not None:
            payload["session_locked"] = bool(session_locked)
        return self._request("POST", "/ipc/tray-heartbeat", json=payload)

    def enroll(self, code: str, device_name: str = "Windows PC") -> dict[str, Any]:
        clean_code = str(code or "").strip().upper()
        if len(clean_code) < 8:
            raise IPCClientError("Mã ghép đôi phải gồm đúng 8 ký tự.")
        return self._request(
            "POST",
            "/ipc/enroll",
            json={
                "code": clean_code,
                "device_name": (device_name or "Windows PC").strip(),
            },
        )

    def submit_request(
        self,
        request_type: str,
        *,
        subject: str | None = None,
        requested_minutes: int | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "request_type": str(request_type).strip(),
            "reason": str(reason or "").strip(),
        }
        if subject is not None and str(subject).strip():
            payload["subject"] = str(subject).strip()
        if requested_minutes is not None:
            payload["requested_minutes"] = int(requested_minutes)
        return self._request("POST", "/ipc/requests", json=payload)

    def get_requests(self) -> dict[str, Any]:
        return self._request("GET", "/ipc/requests")

    def get_report(self, days: int = 7) -> dict[str, Any]:
        return self._request("GET", "/ipc/report", params={"days": max(1, min(90, int(days)))})

    def get_audit(self, page: int = 1, page_size: int = 20) -> dict[str, Any]:
        return self._request(
            "GET",
            "/ipc/audit",
            params={"page": max(1, int(page)), "page_size": max(1, min(100, int(page_size)))},
        )


class TrayController:
    """Bộ điều phối vòng lặp nền của Tray UI: heartbeat F5, poll status/notif/feedback NT3."""

    def __init__(
        self,
        ipc_client: IPCClient,
        *,
        heartbeat_interval_sec: float = 5.0,
        poll_interval_sec: float = 2.0,
        request_poll_interval_sec: float = 10.0,
        idle_fn: Callable[[], float] = get_system_idle_seconds,
        session_locked_fn: Callable[[], bool] = is_session_locked,
        lock_workstation_fn: Callable[[], Any] | None = None,
        lock_retry_interval_sec: float = 2.5,
        on_status: Callable[[dict[str, Any]], None] | None = None,
        on_notification: Callable[[dict[str, Any]], None] | None = None,
        on_request_feedback: Callable[[dict[str, Any]], None] | None = None,
        on_connection_change: Callable[[bool, str], None] | None = None,
    ) -> None:
        self.ipc_client = ipc_client
        self.heartbeat_interval_sec = max(0.05, float(heartbeat_interval_sec))
        self.poll_interval_sec = max(0.05, float(poll_interval_sec))
        self.request_poll_interval_sec = max(0.05, float(request_poll_interval_sec))
        self._idle_fn = idle_fn
        self._session_locked_fn = session_locked_fn
        self._lock_workstation_fn = lock_workstation_fn
        self.lock_retry_interval_sec = max(0.2, float(lock_retry_interval_sec))
        self._last_lock_enforced_mono: float = -9999.0
        self.on_status = on_status
        self.on_notification = on_notification
        self.on_request_feedback = on_request_feedback
        self.on_connection_change = on_connection_change

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._tray_visible: bool = True
        self._last_notif_id: int = 0
        self._last_status: dict[str, Any] | None = None
        self._connected: bool = False
        self._request_tracker = RequestFeedbackTracker()
        self._last_hb_mono: float = -9999.0
        self._last_req_poll_mono: float = -9999.0

    @property
    def last_status(self) -> dict[str, Any] | None:
        return dict(self._last_status) if self._last_status is not None else None

    def set_tray_visible(self, visible: bool, send_immediately: bool = False) -> None:
        self._tray_visible = bool(visible)
        if send_immediately:
            try:
                self.ipc_client.send_heartbeat(
                    tray_visible=self._tray_visible,
                    idle_sec=self._safe_idle(),
                    session_locked=self._safe_session_locked(),
                )
            except IPCClientError:
                pass

    def _safe_idle(self) -> float:
        try:
            return max(0.0, float(self._idle_fn()))
        except Exception:
            return 0.0

    def _safe_session_locked(self) -> bool:
        try:
            return bool(self._session_locked_fn())
        except Exception:
            return False

    def _set_connected(self, connected: bool, detail: str = "") -> None:
        if self._connected != connected:
            self._connected = connected
            if self.on_connection_change is not None:
                self.on_connection_change(connected, detail)

    def poll_once(self) -> dict[str, Any]:
        """Thực hiện 1 nhịp đồng bộ IPC (heartbeat + status + notifications + request feedback)."""
        now_mono = time.monotonic()
        result: dict[str, Any] = {
            "connected": False,
            "heartbeat_sent": False,
            "status": None,
            "notifications": [],
            "request_feedback": [],
            "lock_enforced": False,
        }

        try:
            if (now_mono - self._last_hb_mono) >= self.heartbeat_interval_sec:
                self.ipc_client.send_heartbeat(
                    tray_visible=self._tray_visible,
                    idle_sec=self._safe_idle(),
                    session_locked=self._safe_session_locked(),
                )
                self._last_hb_mono = now_mono
                result["heartbeat_sent"] = True

            status = self.ipc_client.get_status()
            self._last_status = status
            result["status"] = status
            result["connected"] = True
            tinfo = status.get("time") if isinstance(status, dict) else None
            is_locked_policy = bool(isinstance(tinfo, dict) and tinfo.get("locked"))
            if is_locked_policy:
                if (
                    self._lock_workstation_fn is not None
                    and not self._safe_session_locked()
                    and (now_mono - self._last_lock_enforced_mono) >= self.lock_retry_interval_sec
                ):
                    self._last_lock_enforced_mono = now_mono
                    try:
                        self._lock_workstation_fn()
                        result["lock_enforced"] = True
                    except Exception as exc:
                        logger.warning("Không khóa được phiên người dùng từ Tray UI: %s", exc)
            else:
                self._last_lock_enforced_mono = -9999.0
            self._set_connected(True, "Đã kết nối OGK-Agent Service.")
            if self.on_status is not None:
                self.on_status(status)

            notifs = self.ipc_client.get_notifications(since_id=self._last_notif_id)
            for item in notifs:
                nid = int(item.get("id") or 0)
                if nid > self._last_notif_id:
                    self._last_notif_id = nid
                result["notifications"].append(item)
                if self.on_notification is not None:
                    self.on_notification(item)

            if (now_mono - self._last_req_poll_mono) >= self.request_poll_interval_sec:
                self._last_req_poll_mono = now_mono
                req_data = self.ipc_client.get_requests()
                items = req_data.get("items") or []
                if isinstance(items, list) and not req_data.get("offline_fallback"):
                    feedback_list = self._request_tracker.ingest(items)
                    result["request_feedback"] = feedback_list
                    for fb in feedback_list:
                        if self.on_request_feedback is not None:
                            self.on_request_feedback(fb)
        except IPCClientError as exc:
            self._set_connected(False, str(exc))
            result["error"] = str(exc)

        return result

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="ogk-tray-controller",
            daemon=True,
        )
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                logger.debug("Lỗi vòng lặp TrayController: %s", exc)
            self._stop_event.wait(timeout=self.poll_interval_sec)

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
