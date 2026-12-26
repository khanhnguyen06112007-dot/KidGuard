"""[N6.2] Kênh IPC cục bộ (HTTP 127.0.0.1 + Bearer token) & cơ chế chống ẩn F5.

- Chỉ lắng nghe trên địa chỉ loopback (`127.0.0.1` / `localhost`); từ chối mọi host khác.
- Mọi endpoint yêu cầu header `Authorization: Bearer <ipc_token>` đối chiếu hằng thời gian.
- Tệp `ipc_token.txt` đặt trong `%ProgramData%\\KidGuard\\`, có thể áp ACL chỉ cho
  `BUILTIN\\Users` quyền đọc (read-only) qua `apply_ipc_token_read_acl()`.
- `TrayWatchdog` thực thi cơ chế **chống lạm dụng / chống chế độ ẩn (F5)**: theo dõi
  nhịp tim định kỳ từ Tray UI; nếu `tray_visible=False` hoặc mất nhịp tim quá hạn,
  Service chủ động dừng sạch sẽ.
"""

from __future__ import annotations

import hmac
import http.server
import json
import logging
import secrets
import socketserver
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from agent.service.acl_setup import apply_ipc_token_read_acl

logger = logging.getLogger("ogk_agent.ipc")

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})


def load_or_create_ipc_token(
    data_dir: Path,
    *,
    apply_acl: bool = False,
) -> tuple[Path, str]:
    """Đọc hoặc sinh token IPC 32-byte hex tại <data_dir>/ipc_token.txt."""
    base = Path(data_dir)
    base.mkdir(parents=True, exist_ok=True)
    token_path = base / "ipc_token.txt"

    token = ""
    if token_path.is_file():
        token = token_path.read_text(encoding="utf-8").strip()
    if len(token) < 32:
        token = secrets.token_hex(32)
        token_path.write_text(token, encoding="utf-8")

    if apply_acl:
        apply_ipc_token_read_acl(token_path)
    return token_path, token


class TrayWatchdog:
    """Cơ chế chống chế độ ẩn (F5): theo dõi khả năng hiển thị và nhịp tim của Tray UI."""

    def __init__(
        self,
        *,
        startup_grace_sec: float = 30.0,
        heartbeat_timeout_sec: float = 20.0,
        enforce_f5: bool = True,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.startup_grace_sec = max(0.05, float(startup_grace_sec))
        self.heartbeat_timeout_sec = max(0.05, float(heartbeat_timeout_sec))
        self.enforce_f5 = bool(enforce_f5)
        self._monotonic_fn = monotonic_fn
        self._lock = threading.RLock()
        self._started_mono = float(self._monotonic_fn())
        self._last_heartbeat_mono: float | None = None
        self._tray_visible: bool = False
        self._tray_pid: int | None = None
        self._should_stop: bool = False
        self._stop_reason: str = ""

    def reset_start_time(self) -> None:
        with self._lock:
            self._started_mono = float(self._monotonic_fn())
            self._last_heartbeat_mono = None
            self._tray_visible = False
            self._should_stop = False
            self._stop_reason = ""

    def record_heartbeat(
        self,
        *,
        tray_visible: bool,
        pid: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            now_mono = float(self._monotonic_fn())
            self._last_heartbeat_mono = now_mono
            self._tray_visible = bool(tray_visible)
            if pid is not None:
                self._tray_pid = int(pid)
            if self.enforce_f5 and not self._tray_visible:
                self._should_stop = True
                self._stop_reason = "tray_ui_not_visible"
            return self.status()

    def check(self) -> dict[str, Any]:
        with self._lock:
            if self.enforce_f5 and not self._should_stop:
                now_mono = float(self._monotonic_fn())
                if self._last_heartbeat_mono is None:
                    if (now_mono - self._started_mono) >= self.startup_grace_sec:
                        self._should_stop = True
                        self._stop_reason = "tray_ui_startup_timeout"
                elif (now_mono - self._last_heartbeat_mono) >= self.heartbeat_timeout_sec:
                    self._should_stop = True
                    self._stop_reason = "tray_ui_heartbeat_timeout"
            return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            now_mono = float(self._monotonic_fn())
            last_age = (
                round(max(0.0, now_mono - self._last_heartbeat_mono), 2)
                if self._last_heartbeat_mono is not None
                else None
            )
            return {
                "enforce_f5": self.enforce_f5,
                "tray_visible": self._tray_visible,
                "tray_pid": self._tray_pid,
                "heartbeat_received": self._last_heartbeat_mono is not None,
                "last_heartbeat_age_sec": last_age,
                "startup_grace_sec": self.startup_grace_sec,
                "heartbeat_timeout_sec": self.heartbeat_timeout_sec,
                "should_stop": self._should_stop,
                "stop_reason": self._stop_reason,
            }


def _build_local_offline_report(store: Any, days: int = 7) -> dict[str, Any]:
    """Tạo báo cáo cục bộ dự phòng khi mất kết nối server (NT5)."""
    events = store.get_unsynced_events(limit=500) if store is not None else []
    app_counter: Counter[str] = Counter()
    domain_counter: Counter[str] = Counter()
    blocked_apps = 0
    blocked_domains = 0
    for ev in events:
        etype = ev.get("type")
        subj = str(ev.get("subject") or "")
        if etype in ("app_start", "app_stop"):
            app_counter[subj] += max(1, int(ev.get("duration_sec") or 0))
        elif etype == "domain_query":
            domain_counter[subj] += 1
        elif etype == "blocked_app":
            blocked_apps += 1
        elif etype == "blocked_domain":
            blocked_domains += 1
    return {
        "offline_fallback": True,
        "period_days": days,
        "top_apps": [
            {"subject": k, "duration_sec": v, "count": 1}
            for k, v in app_counter.most_common(10)
        ],
        "top_domains": [
            {"subject": k, "duration_sec": 0, "count": v}
            for k, v in domain_counter.most_common(10)
        ],
        "blocked_summary": {
            "total_blocked": blocked_apps + blocked_domains,
            "blocked_apps": blocked_apps,
            "blocked_domains": blocked_domains,
        },
        "pending_requests_count": 0,
        "recent_requests": [],
    }


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LocalIPCServer:
    """HTTP IPC Server chỉ lắng nghe 127.0.0.1 với xác thực Bearer token cho Tray UI."""

    def __init__(
        self,
        runtime: Any,
        token: str,
        *,
        host: str = "127.0.0.1",
        port: int = 18765,
        watchdog: TrayWatchdog | None = None,
    ) -> None:
        clean_host = str(host or "").strip().lower()
        if clean_host not in ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(
                f"Kênh IPC chỉ được phép bind loopback (127.0.0.1/localhost), nhận được: {host!r}."
            )
        if not token or len(str(token).strip()) < 16:
            raise ValueError("IPC Bearer token phải dài tối thiểu 16 ký tự.")

        self.runtime = runtime
        self._token = str(token).strip()
        self.host = clean_host
        self.port = int(port)
        self.watchdog = watchdog or TrayWatchdog(enforce_f5=True)
        self._server: _ThreadedHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def _is_authorized(self, headers: Any) -> bool:
        auth = str(headers.get("Authorization") or "")
        if not auth.lower().startswith("bearer "):
            return False
        presented = auth[7:].strip()
        return hmac.compare_digest(presented, self._token)

    def start(self) -> None:
        if self._server is not None:
            return
        ipc = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _read_json_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0:
                    return {}
                raw = self.rfile.read(min(length, 1024 * 1024))
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}

            def _require_auth(self) -> bool:
                if ipc._is_authorized(self.headers):
                    return True
                self._send_json(401, {"detail": "Thiếu hoặc sai IPC Bearer token."})
                return False

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if not self._require_auth():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path == "/ipc/status":
                    st = ipc.runtime.get_status()
                    st["tray_watchdog"] = ipc.watchdog.status()
                    self._send_json(200, st)
                    return

                if path == "/ipc/notifications":
                    try:
                        since_id = int((qs.get("since_id") or ["0"])[0])
                    except ValueError:
                        since_id = 0
                    items = ipc.runtime.get_notifications_since(since_id)
                    self._send_json(200, {"items": items})
                    return

                if path == "/ipc/requests":
                    client = getattr(ipc.runtime, "sync_client", None)
                    if client is None:
                        self._send_json(200, {"items": [], "total": 0, "offline_fallback": True})
                        return
                    try:
                        data = client.fetch_child_requests()
                        self._send_json(200, data)
                    except Exception as exc:
                        self._send_json(200, {"items": [], "total": 0, "offline_fallback": True, "error": str(exc)})
                    return

                if path == "/ipc/report":
                    try:
                        days = int((qs.get("days") or ["7"])[0])
                    except ValueError:
                        days = 7
                    client = getattr(ipc.runtime, "sync_client", None)
                    if client is not None:
                        try:
                            self._send_json(200, client.fetch_device_report(days=days))
                            return
                        except Exception:
                            pass
                    self._send_json(200, _build_local_offline_report(ipc.runtime.store, days=days))
                    return

                if path == "/ipc/audit":
                    try:
                        page = int((qs.get("page") or ["1"])[0])
                        page_size = int((qs.get("page_size") or ["20"])[0])
                    except ValueError:
                        page, page_size = 1, 20
                    client = getattr(ipc.runtime, "sync_client", None)
                    if client is None:
                        self._send_json(200, {"items": [], "total": 0, "offline_fallback": True})
                        return
                    try:
                        self._send_json(200, client.fetch_device_audit(page=page, page_size=page_size))
                    except Exception as exc:
                        self._send_json(200, {"items": [], "total": 0, "offline_fallback": True, "error": str(exc)})
                    return

                self._send_json(404, {"detail": "Không tìm thấy endpoint IPC."})

            def do_POST(self) -> None:
                if not self._require_auth():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                try:
                    body = self._read_json_body()
                except Exception:
                    self._send_json(400, {"detail": "JSON body không hợp lệ."})
                    return

                if path == "/ipc/tray-heartbeat":
                    tray_visible = bool(body.get("tray_visible", True))
                    pid = body.get("pid")
                    idle_sec = body.get("idle_sec")
                    session_locked = body.get("session_locked")
                    if idle_sec is not None or session_locked is not None:
                        ipc.runtime.time_enforcer.update_tray_activity(
                            idle_sec=float(idle_sec) if idle_sec is not None else None,
                            session_locked=bool(session_locked) if session_locked is not None else None,
                        )
                    wd_status = ipc.watchdog.record_heartbeat(
                        tray_visible=tray_visible,
                        pid=int(pid) if pid is not None else None,
                    )
                    if wd_status["should_stop"]:
                        ipc.runtime.push_notification(
                            {
                                "type": "service_stopping_f5",
                                "subject": "tray_ui_not_visible",
                                "reason": (
                                    "Biểu tượng Tray UI không hiển thị; OGK-Agent tự dừng "
                                    "để bảo đảm cơ chế chống chế độ ẩn (F5)."
                                ),
                                "rule_author": "Hệ thống (F5)",
                            }
                        )
                        ipc.runtime.request_stop(wd_status["stop_reason"])
                    self._send_json(
                        200,
                        {
                            "ok": not wd_status["should_stop"],
                            "tray_watchdog": wd_status,
                        },
                    )
                    return

                if path == "/ipc/enroll":
                    code = str(body.get("code") or "").strip()
                    client = getattr(ipc.runtime, "sync_client", None)
                    if client is None:
                        self._send_json(503, {"detail": "Chưa cấu hình kết nối OGK-Server/pinning."})
                        return
                    try:
                        res = client.enroll(
                            code,
                            device_name=str(body.get("device_name") or "Windows PC"),
                        )
                        if getattr(ipc.runtime, "enable_ws", False):
                            client.start_ws_listener()
                        self._send_json(201, res)
                    except Exception as exc:
                        self._send_json(400, {"detail": str(exc)})
                    return

                if path == "/ipc/requests":
                    req_type = str(body.get("request_type") or "").strip()
                    subject = body.get("subject")
                    requested_minutes = body.get("requested_minutes")
                    reason = str(body.get("reason") or "")
                    client = getattr(ipc.runtime, "sync_client", None)
                    if client is not None:
                        try:
                            res = client.submit_child_request(
                                req_type,
                                subject=subject,
                                requested_minutes=requested_minutes,
                                reason=reason,
                            )
                            self._send_json(201, res)
                            return
                        except Exception as exc:
                            logger.debug("Gửi yêu cầu trực tuyến thất bại, đệm cục bộ: %s", exc)
                    # Dự phòng ngoại tuyến: ghi sự kiện unlock_request vào LocalStore
                    if ipc.runtime.store is not None:
                        subj_clean = str(subject or req_type or "extra_time")[:120]
                        ipc.runtime.store.enqueue_event("unlock_request", subj_clean, 0)
                    self._send_json(
                        202,
                        {
                            "status": "queued_offline",
                            "request_type": req_type,
                            "subject": subject,
                        },
                    )
                    return

                self._send_json(404, {"detail": "Không tìm thấy endpoint IPC."})

        self._server = _ThreadedHTTPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="ogk-ipc-server",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
            finally:
                srv.server_close()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
