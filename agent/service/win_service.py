"""[N6.1] Đóng gói OGK-Agent thành Windows Service (LocalSystem, pywin32).

Thiết kế minh bạch (tuyệt đối KHÔNG ẩn tiến trình, KHÔNG ẩn dịch vụ, KHÔNG rootkit):
- Tên dịch vụ SCM rõ ràng: ``OGK-Agent`` (``OpenGuard Kids Agent Service (OGK-Agent)``).
- Chạy dưới quyền ``LocalSystem``; tự chèn ``REPO_ROOT`` vào ``sys.path`` và ép
  ``stdout``/``stderr`` UTF-8 để không crash dưới SCM (``cwd = C:\\Windows\\System32``).
- Điều phối trọn bộ: ``LocalStore``, ``OfflineExpiryMonitor``, ``PinnedTransport`` +
  ``SyncClient``, ``TimeEnforcer``, ``AppController``, ``LocalDNSProxyServer`` và hàng đợi
  thông báo minh bạch NT4 có số thứ tự tăng dần.
- Khi dừng chủ động (exit code 0), báo ``SERVICE_STOPPED`` sạch sẽ để SCM (với
  ``failureflag 0``) không tự khởi động lại trái ý định chống chế độ ẩn F5.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Bảo đảm UTF-8 cho log/console trên Windows (tránh lỗi cp1252)
for _stream_name in ("stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if _stream is not None and hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.service.app_controller import AppController
from agent.service.config import AgentConfig, OfflineExpiryMonitor
from agent.service.dns_proxy import (
    DomainPolicyEngine,
    LocalDNSProxyServer,
    restore_windows_loopback_dns,
)
from agent.service.ipc_server import (
    LocalIPCServer,
    TrayWatchdog,
    load_or_create_ipc_token,
)
from agent.service.local_store import LocalStore
from agent.service.sync_client import (
    CertificatePinningError,
    DeviceRevokedError,
    PinnedTransport,
    SyncAuthError,
    SyncClient,
    load_pinning_metadata,
)
from agent.service.time_enforcer import (
    TimeEnforcer,
    is_running_in_session_zero,
    lock_active_user_session,
)
from shared.constants import default_policy_rules

logger = logging.getLogger("ogk_agent.service")

SERVICE_NAME = "OGK-Agent"
SERVICE_DISPLAY_NAME = "OpenGuard Kids Agent Service (OGK-Agent)"
SERVICE_DESCRIPTION = (
    "Dịch vụ nền minh bạch của KidGuard (OpenGuard Kids) thực thi hạn mức thời gian (F1), "
    "lọc ứng dụng/DNS cục bộ (F2) và đồng bộ bảo mật với OGK-Server."
)


class OGKAgentRuntime:
    """Bộ điều phối vòng đời nền cho OGK-Agent Windows Service."""

    def __init__(
        self,
        config: AgentConfig | None = None,
        *,
        store: LocalStore | None = None,
        sync_client: SyncClient | None = None,
        enable_dns: bool = True,
        enable_ws: bool = True,
        enable_ipc: bool = True,
        enforce_f5: bool = True,
        tray_startup_grace_sec: float = 30.0,
        tray_heartbeat_timeout_sec: float = 20.0,
        apply_ipc_acl: bool = False,
        enforce_tick_sec: float = 1.0,
        sync_interval_sec: float | None = None,
        max_notifications: int = 200,
        on_stop_requested: Any = None,
    ) -> None:
        self.config = config or AgentConfig.from_env()
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self._owns_store = store is None
        self.store = store or LocalStore(self.config.data_dir / "agent_cache.db")
        self.offline_monitor = OfflineExpiryMonitor(
            self.store,
            expire_mode=self.config.expire_mode,
            expire_days=self.config.expire_days,
        )

        self.enable_dns = bool(enable_dns)
        self.enable_ws = bool(enable_ws)
        self.enable_ipc = bool(enable_ipc)
        self.enforce_f5 = bool(enforce_f5)
        self.apply_ipc_acl = bool(apply_ipc_acl)
        self.enforce_tick_sec = max(0.05, float(enforce_tick_sec))
        self.sync_interval_sec = (
            max(1.0, float(sync_interval_sec))
            if sync_interval_sec is not None
            else float(self.config.heartbeat_interval_sec)
        )
        self._on_stop_requested = on_stop_requested

        self.tray_watchdog = TrayWatchdog(
            startup_grace_sec=tray_startup_grace_sec,
            heartbeat_timeout_sec=tray_heartbeat_timeout_sec,
            enforce_f5=self.enforce_f5,
        )
        self.ipc_token_path: Path | None = None
        self.ipc_token: str = ""
        self.ipc_server: LocalIPCServer | None = None

        self._notif_lock = threading.RLock()
        self._notif_seq = 0
        self._notifications: deque[dict[str, Any]] = deque(maxlen=max(10, int(max_notifications)))

        cached_policy = self.store.load_policy(
            hmac_secret=self.config.policy_hmac_secret or None,
            strict=False,
        )
        initial_rules = (
            cached_policy["rules"] if cached_policy else default_policy_rules("6-11")
        )
        initial_policy_id = cached_policy["id"] if cached_policy else None

        self.time_enforcer = TimeEnforcer(
            store=self.store,
            policy_rules=initial_rules,
            policy_id=initial_policy_id,
            lock_fn=self._lock_user_session,
            on_notification=self.push_notification,
        )
        self.app_controller = AppController(
            policy_rules=initial_rules,
            policy_id=initial_policy_id,
            store=self.store,
            on_notification=self.push_notification,
        )
        cached_cats = self.store.load_domain_categories()
        self.domain_engine = DomainPolicyEngine(
            policy_rules=initial_rules,
            categories=cached_cats if cached_cats else None,
        )
        self.dns_proxy: LocalDNSProxyServer | None = None
        if self.enable_dns:
            self.dns_proxy = LocalDNSProxyServer(
                self.domain_engine,
                host=self.config.dns_host,
                port=self.config.dns_port,
                upstream_dns=self.config.upstream_dns,
                store=self.store,
                policy_id=initial_policy_id,
                on_notification=self.push_notification,
            )

        self.sync_client = sync_client or self._build_default_sync_client()

        self._stop_event = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self._running = False
        self._stop_reason: str = ""
        self._last_sync_mono: float = 0.0
        self._last_enforce_mono: float = time.monotonic()

    def _lock_user_session(self) -> dict[str, Any]:
        """Ủy quyền khóa màn hình cho Tray UI ở Session 1 khi Tray đang sống (tránh màn hình đen WTS)."""
        wd = self.tray_watchdog.status()
        age = wd.get("last_heartbeat_age_sec")
        tray_alive = (
            bool(wd.get("tray_visible"))
            and bool(wd.get("heartbeat_received"))
            and age is not None
            and float(age) < float(wd["heartbeat_timeout_sec"])
        )
        if is_running_in_session_zero() and tray_alive:
            return {
                "ok": True,
                "method": "delegated_to_tray_session1",
                "nt6_os_emergency_preserved": True,
            }
        return lock_active_user_session()

    def _build_default_sync_client(self) -> SyncClient | None:
        pin_sha = self.config.server_cert_sha256
        spki_pin: str | None = None
        if not pin_sha and self.config.pinning_path.is_file():
            try:
                meta = load_pinning_metadata(self.config.pinning_path)
                pin_sha = meta["server_cert_sha256"]
                spki_pin = meta.get("server_spki_sha256_b64") or None
            except Exception as exc:
                logger.warning("Không đọc được pinning metadata %s: %s", self.config.pinning_path, exc)
        if not pin_sha:
            logger.info("Chưa cấu hình SHA-256 certificate pin; tạm chạy chế độ cục bộ.")
            return None

        ca_path = REPO_ROOT / "certs" / "ca.crt"
        try:
            transport = PinnedTransport(
                self.config.server_url,
                pin_sha,
                ca_cert_path=ca_path if ca_path.is_file() else None,
                pinned_spki_sha256_b64=spki_pin,
            )
            return SyncClient(
                transport,
                self.store,
                policy_hmac_secret=self.config.policy_hmac_secret,
                require_policy_hmac=bool(self.config.policy_hmac_secret),
                offline_monitor=self.offline_monitor,
                on_policy_updated=self.apply_policy,
                on_server_time=self.time_enforcer.sync_server_time,
                on_command=self.handle_command,
                on_wipe_local_data=self._handle_wipe_local_data,
            )
        except Exception as exc:
            logger.warning("Không khởi tạo được PinnedTransport/SyncClient: %s", exc)
            return None

    def push_notification(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Gắn số thứ tự tăng dần cho thông báo NT4/F1 để Tray UI đọc qua IPC."""
        with self._notif_lock:
            self._notif_seq += 1
            item = dict(payload)
            item["id"] = self._notif_seq
            item.setdefault("ts", datetime.now(timezone.utc).isoformat())
            self._notifications.append(item)
            return item

    def get_notifications_since(self, since_id: int = 0) -> list[dict[str, Any]]:
        target = int(since_id or 0)
        with self._notif_lock:
            return [dict(n) for n in self._notifications if int(n.get("id", 0)) > target]

    def apply_policy(self, policy_record: dict[str, Any]) -> None:
        rules = policy_record.get("rules")
        policy_id = policy_record.get("id")
        if not isinstance(rules, dict):
            return
        self.time_enforcer.update_policy(rules, policy_id=policy_id)
        self.app_controller.update_policy(rules, policy_id=policy_id)
        self.domain_engine.update_policy(rules)
        if self.dns_proxy is not None:
            self.dns_proxy.set_policy_id(policy_id)

    def handle_command(self, command_type: str, payload: dict[str, Any]) -> bool:
        if command_type == "lock_now":
            reason = str(payload.get("reason") or "Phụ huynh yêu cầu khóa máy ngay.")
            self.push_notification(
                {
                    "type": "parent_command",
                    "command_type": "lock_now",
                    "subject": "lock_now",
                    "reason": reason,
                    "rule_author": "Phụ huynh",
                }
            )
            self.time_enforcer.trigger_manual_lock(reason)
            return True
        if command_type == "unlock":
            self.time_enforcer.trigger_unlock()
            self.push_notification(
                {
                    "type": "parent_command",
                    "command_type": "unlock",
                    "subject": "unlock",
                    "reason": "Phụ huynh đã mở khóa thiết bị cho em tiếp tục sử dụng.",
                    "rule_author": "Phụ huynh",
                }
            )
            return True
        if command_type == "add_15m":
            minutes = int(payload.get("minutes", 15))
            self.time_enforcer.add_bonus_minutes(minutes)
            self.push_notification(
                {
                    "type": "parent_command",
                    "command_type": "add_15m",
                    "subject": "add_15m",
                    "minutes": minutes,
                    "reason": f"Phụ huynh vừa cộng thêm {minutes} phút sử dụng hôm nay.",
                    "rule_author": "Phụ huynh",
                }
            )
            return True
        if command_type == "wipe_local_data":
            self.time_enforcer.reset_local_data()
            return True
        return False

    def _handle_wipe_local_data(self, wipe_result: dict[str, int]) -> None:
        self.time_enforcer.reset_local_data()
        self.push_notification(
            {
                "type": "wipe_local_data",
                "subject": "wipe_local_data",
                "reason": "Phụ huynh đã yêu cầu xóa toàn bộ dữ liệu sử dụng của thiết bị.",
                "rule_author": "Phụ huynh",
                "details": wipe_result,
            }
        )

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def stop_reason(self) -> str:
        return self._stop_reason

    def run_single_enforce_cycle(self) -> dict[str, Any]:
        """Thực thi 1 nhịp kiểm soát F1 + F2 + nhóm ứng dụng."""
        now_mono = time.monotonic()
        delta = max(0.0, now_mono - self._last_enforce_mono)
        self._last_enforce_mono = now_mono

        time_status = self.time_enforcer.tick()
        exceeded = self.time_enforcer.get_exceeded_app_groups()
        app_result = self.app_controller.enforce_once(exceeded_groups=exceeded)
        if not time_status.get("locked") and time_status.get("activity_state") == "active":
            self.time_enforcer.record_app_group_usage(app_result["active_app_names"], delta)

        return {
            "time": time_status,
            "apps": app_result,
        }

    def run_single_sync_cycle(self) -> dict[str, Any] | None:
        """Thực thi 1 nhịp đồng bộ với OGK-Server và cập nhật trạng thái hết hạn offline."""
        if self.sync_client is None:
            return None
        try:
            st = self.time_enforcer.get_status()
            res = self.sync_client.run_sync_cycle(
                status="locked" if st["locked"] else st["activity_state"],
                quota_used_sec=int(st["used_sec"]),
                tray_ui_alive=True,
            )
            if res.get("online"):
                self.time_enforcer.set_offline_expired(False)
                if res.get("categories_synced", 0) > 0:
                    self.domain_engine.replace_categories(self.store.load_domain_categories())
            else:
                off = res.get("offline_status")
                if isinstance(off, dict):
                    self.time_enforcer.set_offline_expired(
                        bool(off.get("should_lock")),
                        str(off.get("reason") or ""),
                    )
            return res
        except SyncAuthError:
            # Chưa ghép đôi thiết bị -> chờ Tray UI gửi mã 8 ký tự
            return None
        except (CertificatePinningError, DeviceRevokedError) as exc:
            logger.error("Lỗi bảo mật đồng bộ nghiêm trọng: %s", exc)
            return {"online": False, "security_error": str(exc)}
        except Exception as exc:
            logger.warning("Chu kỳ đồng bộ gặp lỗi: %s", exc)
            return {"online": False, "error": str(exc)}

    def request_stop(self, reason: str = "requested") -> None:
        if not self._stop_reason:
            self._stop_reason = reason
        self._stop_event.set()
        if self._on_stop_requested is not None:
            try:
                self._on_stop_requested(reason)
            except Exception as exc:
                logger.debug("on_stop_requested lỗi: %s", exc)

    def start(self) -> None:
        """Khởi động các dịch vụ con (DNS proxy, WebSocket listener và vòng lặp chính)."""
        if self._running:
            return
        self._stop_event.clear()
        self._stop_reason = ""
        self._running = True
        self._last_enforce_mono = time.monotonic()

        if self.dns_proxy is not None:
            try:
                self.dns_proxy.start()
                logger.info(
                    "DNS Proxy đang lắng nghe tại %s:%s",
                    self.dns_proxy.host,
                    self.dns_proxy.bound_port,
                )
            except OSError as exc:
                logger.warning(
                    "Không bind được DNS Proxy %s:%s (%s) — cần quyền Administrator cho port 53.",
                    self.dns_proxy.host,
                    self.dns_proxy.port,
                    exc,
                )
                self.dns_proxy = None

        if self.enable_ipc:
            try:
                self.ipc_token_path, self.ipc_token = load_or_create_ipc_token(
                    self.config.data_dir,
                    apply_acl=self.apply_ipc_acl,
                )
                self.ipc_server = LocalIPCServer(
                    self,
                    self.ipc_token,
                    host=self.config.ipc_host,
                    port=self.config.ipc_port,
                    watchdog=self.tray_watchdog,
                )
                self.ipc_server.start()
                logger.info(
                    "IPC Server đang lắng nghe tại http://%s:%s",
                    self.ipc_server.host,
                    self.ipc_server.bound_port,
                )
            except Exception as exc:
                logger.warning("Không khởi động được IPC Server: %s", exc)
                self.ipc_server = None

        self.tray_watchdog.reset_start_time()

        if self.enable_ws and self.sync_client is not None:
            try:
                has_creds = self.store.load_credentials() is not None
            except Exception as exc:
                logger.warning(
                    "Không giải mã được thông tin ghép đôi cũ (có thể do đổi ngữ cảnh User/LocalSystem): %s",
                    exc,
                )
                has_creds = False
            if has_creds:
                self.sync_client.start_ws_listener()

        self.push_notification(
            {
                "type": "service_started",
                "subject": SERVICE_NAME,
                "reason": "OGK-Agent đã khởi động ở chế độ minh bạch (NT1).",
                "rule_author": "Hệ thống",
            }
        )

        self._bg_thread = threading.Thread(
            target=self._run_loop,
            name="ogk-agent-main",
            daemon=True,
        )
        self._bg_thread.start()

    def _run_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                # Cơ chế chống chế độ ẩn (F5): nếu Tray UI mất nhịp tim hoặc ẩn -> tự dừng
                wd = self.tray_watchdog.check()
                if wd["should_stop"]:
                    logger.warning(
                        "F5 anti-stealth kích hoạt (%s): OGK-Agent chủ động dừng.",
                        wd["stop_reason"],
                    )
                    self.push_notification(
                        {
                            "type": "service_stopping_f5",
                            "subject": str(wd["stop_reason"]),
                            "reason": "Không nhận được nhịp tim từ biểu tượng Tray UI; dịch vụ tự dừng (F5).",
                            "rule_author": "Hệ thống (F5)",
                        }
                    )
                    try:
                        self.store.enqueue_event("quota_warning", "tray_ui_stopped_f5", 0)
                        if self.sync_client is not None:
                            self.sync_client.flush_offline_events()
                    except Exception as exc:
                        logger.debug("Không đẩy được cảnh báo F5 lên server: %s", exc)
                    self.request_stop(str(wd["stop_reason"]))
                    break

                try:
                    self.run_single_enforce_cycle()
                except Exception as exc:
                    logger.warning("Lỗi trong vòng lặp F1/F2: %s", exc)

                now_mono = time.monotonic()
                if (now_mono - self._last_sync_mono) >= self.sync_interval_sec:
                    self._last_sync_mono = now_mono
                    self.run_single_sync_cycle()

                self._stop_event.wait(timeout=self.enforce_tick_sec)
        finally:
            self._running = False

    def stop(self, timeout: float = 5.0) -> None:
        """Dừng sạch sẽ toàn bộ thành phần của OGK-Agent."""
        self._stop_event.set()
        thread = self._bg_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._bg_thread = None
        self._running = False

        if self.ipc_server is not None:
            try:
                self.ipc_server.stop()
            except Exception:
                pass
        if self.sync_client is not None:
            try:
                self.sync_client.stop_ws_listener(timeout=timeout)
            except Exception:
                pass
        if self.dns_proxy is not None:
            try:
                self.dns_proxy.stop()
            except Exception:
                pass
        if self._owns_store:
            try:
                self.store.close()
            except Exception:
                pass

    def get_status(self) -> dict[str, Any]:
        try:
            paired = self.store.load_credentials() is not None
        except Exception:
            paired = False
        return {
            "service_name": SERVICE_NAME,
            "running": self._running,
            "stop_reason": self._stop_reason,
            "paired": paired,
            "dns_running": self.dns_proxy is not None,
            "dns_port": self.dns_proxy.bound_port if self.dns_proxy is not None else None,
            "ipc_running": self.ipc_server is not None,
            "ipc_port": self.ipc_server.bound_port if self.ipc_server is not None else None,
            "offline_expiry": self.offline_monitor.evaluate().to_dict(),
            "time": self.time_enforcer.get_status(),
            "unsynced_events": self.store.count_unsynced_events(),
        }


try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    _HAS_PYWIN32_SERVICE = True
except ImportError:
    _HAS_PYWIN32_SERVICE = False


if _HAS_PYWIN32_SERVICE:

    class OGKAgentWindowsService(win32serviceutil.ServiceFramework):
        """Windows Service chính thức của OGK-Agent chạy dưới LocalSystem."""

        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args: list[str]) -> None:
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.runtime: OGKAgentRuntime | None = None

        def _signal_stop(self, _reason: str = "") -> None:
            win32event.SetEvent(self.hWaitStop)

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self.runtime is not None:
                self.runtime.request_stop("scm_stop")
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self) -> None:
            servicemanager.LogInfoMsg(f"{SERVICE_NAME} đang khởi động (minh bạch NT1).")
            self.runtime = OGKAgentRuntime(
                apply_ipc_acl=True,
                tray_startup_grace_sec=60.0,
                on_stop_requested=self._signal_stop,
            )
            try:
                self.runtime.start()
                while True:
                    rc = win32event.WaitForSingleObject(self.hWaitStop, 1000)
                    if rc == win32event.WAIT_OBJECT_0:
                        break
                    if not self.runtime.is_running:
                        break
            finally:
                if self.runtime is not None:
                    self.runtime.stop()
                try:
                    restore_windows_loopback_dns()
                except Exception:
                    pass
                servicemanager.LogInfoMsg(f"{SERVICE_NAME} đã dừng sạch (mã thoát 0).")


def main() -> None:
    if not _HAS_PYWIN32_SERVICE:
        raise RuntimeError(
            "Thiếu thư viện pywin32 (win32serviceutil) để chạy OGK-Agent Windows Service."
        )
    win32serviceutil.HandleCommandLine(OGKAgentWindowsService)


if __name__ == "__main__":
    main()
