"""KidGuard Desktop App (All-in-One) — click đúp trên Desktop là chạy trọn bộ.

Tự động điều phối:
1. Kiểm tra & tự tạo chứng chỉ TLS 1.2+ phòng lab + tệp `.env` (4 khóa bí mật ngẫu nhiên
   + `TLS_SERVER_CERT_SHA256`) nếu chưa có.
2. Khởi chạy nền `OGK-Server` (FastAPI + Uvicorn TLS 1.2+ trên cổng 8443) — tự tái sử dụng
   nếu đã có server đang lắng nghe.
3. Kết nối tới Windows Service `OGK-Agent` nếu đã cài, hoặc tự khởi chạy `OGKAgentRuntime`
   cục bộ (IPC `127.0.0.1:18765`, WebSocket, F1/F2, DNS Proxy nếu có quyền Admin).
4. Hiển thị Cửa sổ Điều khiển KidGuard hiện đại (Sáng/Tối) kèm biểu tượng khay hệ thống
   luôn hiển thị (NT1), nút mở nhanh Dashboard Phụ huynh & Giao diện Trẻ (Ẩn danh),
   và đầy đủ hộp thoại trẻ em (NT3/NT4/NT5).
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import queue
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

# Dưới pythonw.exe / PyInstaller --noconsole, sys.stdout và sys.stderr là None;
# gắn tạm sang os.devnull để tránh thư viện gọi .isatty() gây lỗi khởi động.
for _stream_name in ("stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if _stream is None:
        try:
            setattr(sys, _stream_name, open(os.devnull, "w", encoding="utf-8"))
        except Exception:
            pass
    elif hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def get_app_root() -> Path:
    """Trả về thư mục gốc chứa mã nguồn (hoặc thư mục giải nén PyInstaller)."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent


def get_runtime_root() -> Path:
    """Thư mục lưu `.env`, `certs/`, DB khi chạy trực tiếp hoặc từ `.exe`."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


APP_ROOT = get_app_root()
RUNTIME_ROOT = get_runtime_root()
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from agent.service.config import AgentConfig
from agent.service.ipc_server import load_or_create_ipc_token
from agent.service.win_service import OGKAgentRuntime
from agent.tray.dialogs import (
    PALETTE,
    _center_window,
    get_theme_name,
    show_block_explanation_dialog,
    show_enrollment_dialog,
    show_extra_time_request_dialog,
    show_false_positive_dialog,
    show_grace_period_dialog,
    show_quota_warning_dialog,
    show_request_feedback_dialog,
    show_time_status_dialog,
    toggle_theme_name,
)
from agent.tray.ipc_client import IPCClient, TrayController, format_duration_vi, format_notification_vi
from agent.tray.transparency_ui import open_transparency_window
from agent.tray.tray_app import compute_icon_state, create_tray_icon_image
from scripts.generate_certs import generate_lab_certs
from server.config import clear_settings_cache, get_settings

logger = logging.getLogger("kidguard.desktop")


def _load_env_into_environ(env_path: Path) -> None:
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


def _is_writable_dir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".kidguard_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def choose_agent_data_dir() -> Path:
    """Ưu tiên %ProgramData%\\KidGuard\\ nếu ghi được, fallback %LOCALAPPDATA%\\KidGuard\\."""
    env_override = os.environ.get("KIDGUARD_AGENT_DATA_DIR", "").strip()
    if env_override:
        p = Path(env_override)
        p.mkdir(parents=True, exist_ok=True)
        return p

    if sys.platform == "win32":
        program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KidGuard"
        if _is_writable_dir(program_data):
            return program_data
        local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "KidGuard"
        local_app.mkdir(parents=True, exist_ok=True)
        return local_app

    fallback = Path.home() / ".kidguard-agent"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def ensure_runtime_prerequisites(
    runtime_root: Path = RUNTIME_ROOT,
    bundle_root: Path = APP_ROOT,
) -> dict[str, Any]:
    """Tự động chuẩn bị certs TLS 1.2+ và `.env` hợp lệ ngay ở lần mở app đầu tiên."""
    certs_dir = runtime_root / "certs"
    certs_meta = generate_lab_certs(out_dir=certs_dir, force=False)

    env_path = runtime_root / ".env"
    env_example = bundle_root / ".env.example"
    if not env_path.is_file() and env_example.is_file():
        content = env_example.read_text(encoding="utf-8")
    elif env_path.is_file():
        content = env_path.read_text(encoding="utf-8")
    else:
        content = ""

    replacements = {
        "AES_GCM_KEY_B64=REPLACE_WITH_BASE64_32_BYTES_KEY": (
            "AES_GCM_KEY_B64=" + base64.b64encode(os.urandom(32)).decode("ascii")
        ),
        "POLICY_HMAC_SECRET=REPLACE_WITH_RANDOM_HEX_SECRET": (
            "POLICY_HMAC_SECRET=" + secrets.token_hex(32)
        ),
        "JWT_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET": (
            "JWT_SECRET_KEY=" + secrets.token_hex(32)
        ),
        "SESSION_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET": (
            "SESSION_SECRET_KEY=" + secrets.token_hex(32)
        ),
        "TLS_SERVER_CERT_SHA256=REPLACE_WITH_SHA256_FROM_CERTS_PINNING_JSON": (
            "TLS_SERVER_CERT_SHA256=" + certs_meta["server_cert_sha256"]
        ),
    }
    updated = False
    for old_line, new_line in replacements.items():
        if old_line in content:
            content = content.replace(old_line, new_line)
            updated = True

    if (not env_path.is_file() or updated) and content:
        env_path.write_text(content, encoding="utf-8")

    # Đảm bảo biến môi trường được nạp tuyệt đối (ưu tiên đường dẫn runtime_root)
    _load_env_into_environ(env_path)
    os.environ.setdefault("TLS_CERT_PATH", str(certs_dir / "server.crt"))
    os.environ.setdefault("TLS_KEY_PATH", str(certs_dir / "server.key"))
    os.environ.setdefault("TLS_CA_CERT_PATH", str(certs_dir / "ca.crt"))
    os.environ.setdefault("TLS_SERVER_CERT_SHA256", certs_meta["server_cert_sha256"])
    os.environ.setdefault("OGK_PINNING_PATH", str(certs_dir / "pinning.json"))

    if not os.environ.get("DATABASE_URL") or os.environ["DATABASE_URL"].startswith("sqlite:///./"):
        db_file = (runtime_root / "kidguard_server.db").as_posix()
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"

    data_dir = choose_agent_data_dir()
    os.environ.setdefault("KIDGUARD_AGENT_DATA_DIR", str(data_dir))
    clear_settings_cache()

    return {
        "certs_dir": certs_dir,
        "env_path": env_path,
        "data_dir": data_dir,
        "server_cert_sha256": certs_meta["server_cert_sha256"],
    }


def _is_port_open(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_port(host: str, port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_port_open(host, port, timeout=0.3):
            return True
        time.sleep(0.1)
    return False


def open_incognito_url(url: str) -> None:
    """Mở URL trong cửa sổ Ẩn danh (Edge/Chrome) để tránh đè cookie phiên phụ huynh."""
    if sys.platform == "win32":
        candidates = [
            ("msedge", ["--inprivate", url]),
            ("chrome", ["--incognito", url]),
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", ["--inprivate", url]),
            (r"C:\Program Files\Microsoft\Edge\Application\msedge.exe", ["--inprivate", url]),
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", ["--incognito", url]),
        ]
        for exe, args in candidates:
            resolved = exe if Path(exe).is_file() else shutil.which(exe)
            if resolved:
                try:
                    subprocess.Popen([resolved, *args])
                    return
                except OSError:
                    continue
    webbrowser.open(url)


def _setup_logging(data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = data_dir / "desktop_app.log"
    handlers: list[logging.Handler] = [
        logging.FileHandler(str(log_path), encoding="utf-8"),
    ]
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
    return log_path


class AllInOneBackend:
    """Quản lý vòng đời nền của OGK-Server (TLS 1.2+) và OGK-Agent cục bộ."""

    def __init__(
        self,
        *,
        runtime_root: Path = RUNTIME_ROOT,
        server_port: int | None = None,
        ipc_port: int | None = None,
        enable_dns: bool = True,
    ) -> None:
        self.runtime_root = runtime_root
        self.prereqs = ensure_runtime_prerequisites(runtime_root=runtime_root, bundle_root=APP_ROOT)
        settings = get_settings()

        self.server_host = "127.0.0.1"
        self.server_port = int(server_port if server_port is not None else settings.server_port)
        self.server_url = f"https://{self.server_host}:{self.server_port}"
        self.ipc_host = "127.0.0.1"
        self.ipc_port = int(ipc_port if ipc_port is not None else 18765)
        self.enable_dns = bool(enable_dns)
        self.data_dir: Path = self.prereqs["data_dir"]

        self._uvicorn_server: Any = None
        self._server_thread: threading.Thread | None = None
        self._agent_runtime: OGKAgentRuntime | None = None

        self.owns_server = False
        self.owns_agent = False
        self.server_mode = "stopped"  # "embedded" | "external" | "stopped"
        self.agent_mode = "stopped"   # "local" | "service" | "stopped"
        self.ipc_token_path: Path = self.data_dir / "ipc_token.txt"

    def start(self) -> None:
        """Khởi động OGK-Server và OGK-Agent (tái sử dụng nếu tiến trình ngoài đã chạy)."""
        self._start_or_attach_server()
        self._start_or_attach_agent()

    def _start_or_attach_server(self) -> None:
        if _is_port_open(self.server_host, self.server_port):
            logger.info("Phát hiện OGK-Server đã chạy sẵn tại %s", self.server_url)
            self.owns_server = False
            self.server_mode = "external"
            return

        import uvicorn

        from server.main import create_app

        certs_dir = self.prereqs["certs_dir"]
        cert_file = certs_dir / "server.crt"
        key_file = certs_dir / "server.key"

        app = create_app()
        uv_config = uvicorn.Config(
            app=app,
            host=get_settings().server_host,
            port=self.server_port,
            ssl_certfile=str(cert_file),
            ssl_keyfile=str(key_file),
            ssl_version=ssl.PROTOCOL_TLS_SERVER,
            log_config=None,
            access_log=False,
            log_level="warning",
        )
        uv_server = uvicorn.Server(uv_config)
        # Tránh uvicorn đăng ký signal handler trong luồng phụ
        uv_server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        def _serve() -> None:
            try:
                uv_server.run()
            except Exception:
                logger.exception("Lỗi khi chạy OGK-Server nền.")

        self._uvicorn_server = uv_server
        self._server_thread = threading.Thread(
            target=_serve,
            name="kidguard-embedded-server",
            daemon=True,
        )
        self._server_thread.start()

        if not _wait_for_port(self.server_host, self.server_port, timeout=12.0):
            raise RuntimeError(f"OGK-Server không lắng nghe trên {self.server_url} sau 12 giây.")

        self.owns_server = True
        self.server_mode = "embedded"
        logger.info("Đã khởi chạy OGK-Server TLS 1.2+ tại %s", self.server_url)

    def _start_or_attach_agent(self) -> None:
        if _is_port_open(self.ipc_host, self.ipc_port):
            logger.info(
                "Phát hiện OGK-Agent Service đã lắng nghe IPC tại http://%s:%s",
                self.ipc_host,
                self.ipc_port,
            )
            self.owns_agent = False
            self.agent_mode = "service"
            program_data_tok = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KidGuard" / "ipc_token.txt"
            if program_data_tok.is_file():
                self.ipc_token_path = program_data_tok
            return

        # Đảm bảo tồn tại token IPC trước khi Tray UI kết nối
        token_path, _ = load_or_create_ipc_token(self.data_dir, apply_acl=False)
        self.ipc_token_path = token_path

        agent_cfg = AgentConfig.from_env(
            env_file=self.prereqs["env_path"],
            environ={
                **os.environ,
                "KIDGUARD_AGENT_DATA_DIR": str(self.data_dir),
                "OGK_SERVER_URL": self.server_url,
                "OGK_PINNING_PATH": str(self.prereqs["certs_dir"] / "pinning.json"),
                "TLS_SERVER_CERT_SHA256": str(self.prereqs["server_cert_sha256"]),
                "AGENT_IPC_PORT": str(self.ipc_port),
            },
        )
        # AgentConfig.from_env có thể chưa đọc AGENT_IPC_PORT ở một số bản — ép chắc chắn
        agent_cfg = AgentConfig(
            data_dir=agent_cfg.data_dir,
            server_url=self.server_url,
            pinning_path=self.prereqs["certs_dir"] / "pinning.json",
            server_cert_sha256=str(self.prereqs["server_cert_sha256"]),
            policy_hmac_secret=agent_cfg.policy_hmac_secret,
            expire_mode=agent_cfg.expire_mode,
            expire_days=agent_cfg.expire_days,
            heartbeat_interval_sec=agent_cfg.heartbeat_interval_sec,
            dns_host=agent_cfg.dns_host,
            dns_port=agent_cfg.dns_port,
            upstream_dns=agent_cfg.upstream_dns,
            ipc_host=self.ipc_host,
            ipc_port=self.ipc_port,
        )

        runtime = OGKAgentRuntime(
            config=agent_cfg,
            enable_dns=self.enable_dns,
            enable_ws=True,
            enable_ipc=True,
            enforce_f5=True,
            tray_startup_grace_sec=60.0,
            apply_ipc_acl=False,
        )
        runtime.start()
        if not _wait_for_port(self.ipc_host, self.ipc_port, timeout=8.0):
            runtime.stop()
            raise RuntimeError(
                f"OGK-Agent IPC không lắng nghe trên http://{self.ipc_host}:{self.ipc_port}."
            )

        self._agent_runtime = runtime
        self.owns_agent = True
        self.agent_mode = "local"
        logger.info("Đã khởi chạy OGK-Agent cục bộ (IPC http://%s:%s)", self.ipc_host, self.ipc_port)

    def stop(self) -> None:
        if self.owns_agent and self._agent_runtime is not None:
            try:
                self._agent_runtime.stop(timeout=4.0)
            except Exception:
                logger.exception("Lỗi khi dừng OGK-Agent cục bộ.")
            self._agent_runtime = None
            self.agent_mode = "stopped"

        if self.owns_server and self._uvicorn_server is not None:
            try:
                self._uvicorn_server.should_exit = True
                if self._server_thread is not None and self._server_thread.is_alive():
                    self._server_thread.join(timeout=5.0)
            except Exception:
                logger.exception("Lỗi khi dừng OGK-Server nền.")
            self._uvicorn_server = None
            self._server_thread = None
            self.server_mode = "stopped"


class KidGuardDesktopApp:
    """Cửa sổ Điều khiển All-in-One trên Desktop + biểu tượng khay hệ thống luôn hiển thị (NT1)."""

    def __init__(self, backend: AllInOneBackend) -> None:
        self.backend = backend
        self.ipc_client = IPCClient(
            host=backend.ipc_host,
            port=backend.ipc_port,
            token_path=backend.ipc_token_path,
        )
        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._root: Any = None
        self._icon: Any = None
        self._current_state = "active"
        self._latest_status: dict[str, Any] | None = None
        self._shutting_down = False

        self._status_var: Any = None
        self._detail_var: Any = None
        self._pair_badge_var: Any = None

        self.controller = TrayController(
            self.ipc_client,
            heartbeat_interval_sec=5.0,
            poll_interval_sec=2.0,
            request_poll_interval_sec=8.0,
            on_status=lambda st: self._ui_queue.put(("status", st)),
            on_notification=lambda n: self._ui_queue.put(("notification", n)),
            on_request_feedback=lambda fb: self._ui_queue.put(("request_feedback", fb)),
            on_connection_change=lambda ok, msg: self._ui_queue.put(("connection", (ok, msg))),
        )

    def _notify_balloon(self, title: str, message: str) -> None:
        if self._icon is None:
            return
        try:
            self._icon.notify(message, title)
        except Exception:
            pass

    def _build_pystray_icon(self) -> Any:
        import pystray

        menu = pystray.Menu(
            pystray.MenuItem(
                "Mở KidGuard Desktop",
                lambda _i, _m: self._ui_queue.put(("show_window", None)),
                default=True,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Dashboard Phụ huynh (Web)",
                lambda _i, _m: self._ui_queue.put(("open_parent_web", None)),
            ),
            pystray.MenuItem(
                "Giao diện Trẻ (Ẩn danh)",
                lambda _i, _m: self._ui_queue.put(("open_child_web", None)),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Hôm nay em đã dùng gì",
                lambda _i, _m: self._ui_queue.put(("open_transparency", None)),
            ),
            pystray.MenuItem(
                "Xin thêm giờ",
                lambda _i, _m: self._ui_queue.put(("open_extra_time", None)),
            ),
            pystray.MenuItem(
                "Con nghĩ trang này bị chặn nhầm",
                lambda _i, _m: self._ui_queue.put(("open_false_positive", "")),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Tắt hẳn KidGuard",
                lambda _i, _m: self._ui_queue.put(("quit", None)),
            ),
        )
        return pystray.Icon("KidGuard", create_tray_icon_image("active"), "KidGuard All-in-One", menu)

    def _apply_window_icon(self) -> None:
        icon_file = APP_ROOT / "assets" / "kidguard.ico"
        if not icon_file.is_file():
            icon_file = RUNTIME_ROOT / "assets" / "kidguard.ico"
        if icon_file.is_file():
            try:
                self._root.iconbitmap(str(icon_file))
            except Exception:
                pass

    def _build_main_window(self) -> None:
        import tkinter as tk

        root = self._root
        for child in root.winfo_children():
            if not isinstance(child, tk.Toplevel):
                child.destroy()

        root.title("KidGuard · All-in-One")
        root.configure(bg=PALETTE["bg"])
        root.resizable(False, False)
        self._apply_window_icon()
        _center_window(root, 420, 610)
        # Bấm X chỉ thu gọn xuống khay hệ thống để đảm bảo biểu tượng luôn hiện (NT1)
        root.protocol("WM_DELETE_WINDOW", self._minimize_to_tray)

        if self._status_var is None:
            self._status_var = tk.StringVar(value="Đang kết nối...")
        if self._detail_var is None:
            self._detail_var = tk.StringVar(value="Chờ tín hiệu từ OGK-Agent")
        if self._pair_badge_var is None:
            self._pair_badge_var = tk.StringVar(value="Chưa ghép đôi")

        # --- Header ---
        header = tk.Frame(root, bg=PALETTE["bg"], padx=20, pady=14)
        header.pack(fill="x")
        title_box = tk.Frame(header, bg=PALETTE["bg"])
        title_box.pack(side="left")
        tk.Label(
            title_box,
            text="🛡️ KidGuard",
            font=("Segoe UI", 14, "bold"),
            fg=PALETTE["text"],
            bg=PALETTE["bg"],
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="All-in-One · Công cụ đồng hành minh bạch",
            font=("Segoe UI", 8),
            fg=PALETTE["muted"],
            bg=PALETTE["bg"],
        ).pack(anchor="w")

        theme_lbl = "☀️ Sáng" if get_theme_name() == "dark" else "🌙 Tối"
        tk.Button(
            header,
            text=theme_lbl,
            command=self._toggle_theme,
            bg=PALETTE["tile"],
            fg=PALETTE["text"],
            activebackground=PALETTE["primary"],
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            padx=10,
            pady=5,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(side="right")

        body = tk.Frame(root, bg=PALETTE["bg"], padx=20)
        body.pack(fill="both", expand=True)

        # --- Dải 3 thẻ trạng thái trực tiếp ---
        status_row = tk.Frame(body, bg=PALETTE["bg"])
        status_row.pack(fill="x", pady=(0, 10))
        for col in range(3):
            status_row.columnconfigure(col, weight=1, uniform="st")

        srv_lbl = f":{self.backend.server_port}" + (" (Sẵn có)" if self.backend.server_mode == "external" else " (TLS)")
        agt_lbl = "Win Service" if self.backend.agent_mode == "service" else "Cục bộ"

        self._make_status_chip(status_row, 0, "SERVER HTTPS", srv_lbl, PALETTE["success"])
        self._make_status_chip(status_row, 1, "AGENT", agt_lbl, PALETTE["primary"])

        pair_card = tk.Frame(
            status_row,
            bg=PALETTE["card"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=8,
            pady=7,
        )
        pair_card.grid(row=0, column=2, sticky="nsew", padx=(4, 0))
        tk.Label(pair_card, text="THIẾT BỊ", font=("Segoe UI", 7, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
        tk.Label(pair_card, textvariable=self._pair_badge_var, font=("Segoe UI", 9, "bold"), fg=PALETTE["warning"], bg=PALETTE["card"]).pack(anchor="w")

        # --- Thẻ Hero thời gian còn lại ---
        hero = tk.Frame(
            body,
            bg=PALETTE["card"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=16,
            pady=13,
        )
        hero.pack(fill="x", pady=(0, 12))
        tk.Label(hero, text="CÒN LẠI HÔM NAY", font=("Segoe UI", 8, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
        tk.Label(hero, textvariable=self._status_var, font=("Segoe UI", 21, "bold"), fg=PALETTE["success"], bg=PALETTE["card"]).pack(anchor="w", pady=(2, 2))
        tk.Label(
            hero,
            textvariable=self._detail_var,
            font=("Segoe UI", 9),
            fg=PALETTE["muted"],
            bg=PALETTE["card"],
            wraplength=340,
            justify="left",
        ).pack(anchor="w")

        # --- Nhóm mở nhanh Web ---
        tk.Label(body, text="TRÌNH DUYỆT QUẢN LÝ & MINH BẠCH", font=("Segoe UI", 7, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w", pady=(0, 5))

        tk.Button(
            body,
            text="🌐  Mở Dashboard Phụ huynh",
            command=lambda: self._ui_queue.put(("open_parent_web", None)),
            bg=PALETTE["primary_dark"],
            fg="#FFFFFF",
            activebackground=PALETTE["primary"],
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            pady=10,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        ).pack(fill="x", pady=(0, 6))

        tk.Button(
            body,
            text="🌟  Mở Giao diện Trẻ (Cửa sổ Ẩn danh)",
            command=lambda: self._ui_queue.put(("open_child_web", None)),
            bg=PALETTE["card"],
            fg=PALETTE["text"],
            activebackground=PALETTE["tile"],
            activeforeground=PALETTE["primary"],
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            pady=8,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(fill="x", pady=(0, 12))

        # --- Nhóm công cụ máy trẻ (Lưới 2x2) ---
        tk.Label(body, text="BẢNG ĐIỀU KHIỂN DÀNH CHO TRẺ (NT1–NT5)", font=("Segoe UI", 7, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w", pady=(0, 4))

        grid = tk.Frame(body, bg=PALETTE["bg"])
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1, uniform="tile")
        grid.columnconfigure(1, weight=1, uniform="tile")

        tiles = [
            ("🕒  Thời gian", "open_time", None, 0, 0),
            ("📊  Hôm nay em dùng gì", "open_transparency", None, 0, 1),
            ("🙋  Xin thêm giờ", "open_extra_time", None, 1, 0),
            ("📢  Báo chặn nhầm", "open_false_positive", "", 1, 1),
        ]
        for lbl, act, arg, r, c in tiles:
            btn = tk.Button(
                grid,
                text=lbl,
                command=lambda a=act, p=arg: self._ui_queue.put((a, p)),
                bg=PALETTE["card"],
                fg=PALETTE["text"],
                activebackground=PALETTE["tile"],
                activeforeground=PALETTE["primary"],
                relief="flat",
                bd=0,
                highlightthickness=1,
                highlightbackground=PALETTE["border"],
                font=("Segoe UI", 9, "bold"),
                pady=11,
                cursor="hand2",
            )
            btn.grid(row=r, column=c, sticky="nsew", padx=(0 if c == 0 else 4, 4 if c == 0 else 0), pady=4)

        tk.Button(
            body,
            text="🔗  Ghép đôi thiết bị (nhập mã 8 ký tự)",
            command=lambda: self._ui_queue.put(("open_enroll", None)),
            bg=PALETTE["tile"],
            fg=PALETTE["primary"],
            activebackground=PALETTE["primary"],
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            pady=8,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(fill="x", pady=(8, 12))

        # --- Footer ---
        footer = tk.Frame(body, bg=PALETTE["bg"])
        footer.pack(fill="x")
        footer.columnconfigure(0, weight=1, uniform="ft")
        footer.columnconfigure(1, weight=1, uniform="ft")

        tk.Button(
            footer,
            text="Thu gọn xuống khay",
            command=self._minimize_to_tray,
            bg=PALETTE["tile"],
            fg=PALETTE["muted"],
            relief="flat",
            bd=0,
            pady=7,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).grid(row=0, column=0, sticky="nsew", padx=(0, 4))

        tk.Button(
            footer,
            text="⏻  Tắt KidGuard",
            command=lambda: self._ui_queue.put(("quit", None)),
            bg=PALETTE["danger"],
            fg="#FFFFFF",
            activebackground="#DC2626",
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            pady=7,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).grid(row=0, column=1, sticky="nsew", padx=(4, 0))

        self._update_labels()
        root.deiconify()
        root.lift()

    def _make_status_chip(self, parent: Any, col: int, label: str, value: str, color: str) -> None:
        import tkinter as tk

        card = tk.Frame(
            parent,
            bg=PALETTE["card"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=8,
            pady=7,
        )
        padx = (0, 4) if col == 0 else (4, 4)
        card.grid(row=0, column=col, sticky="nsew", padx=padx)
        tk.Label(card, text=label, font=("Segoe UI", 7, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
        tk.Label(card, text=f"● {value}", font=("Segoe UI", 9, "bold"), fg=color, bg=PALETTE["card"]).pack(anchor="w")

    def _toggle_theme(self) -> None:
        toggle_theme_name()
        self._build_main_window()

    def _minimize_to_tray(self) -> None:
        if self._root is not None:
            self._root.withdraw()
            self._notify_balloon(
                "KidGuard vẫn đang chạy",
                "Nhấn biểu tượng khiên ở khay hệ thống để mở lại bất kỳ lúc nào (NT1).",
            )

    def _update_labels(self) -> None:
        if self._status_var is None or self._detail_var is None or self._pair_badge_var is None:
            return
        st = self._latest_status
        if not st:
            self._status_var.set("Đang kết nối...")
            self._detail_var.set("Chờ tín hiệu từ OGK-Agent")
            self._pair_badge_var.set("● Đang nối")
            return
        if not st.get("paired"):
            self._status_var.set("Chưa ghép đôi")
            self._detail_var.set(
                "Bước 1: Mở Dashboard Phụ huynh tạo mã 8 ký tự. "
                "Bước 2: Bấm 'Ghép đôi thiết bị' bên dưới."
            )
            self._pair_badge_var.set("● Chưa ghép")
            return

        self._pair_badge_var.set("● Đã ghép")
        tinfo = st.get("time") or {}
        windows = ", ".join(tinfo.get("today_allowed_windows") or ["07:00 - 21:00"])
        if tinfo.get("locked"):
            self._status_var.set("Đang tạm khóa")
            self._detail_var.set(str(tinfo.get("lock_reason") or "Đã hết hạn mức hôm nay"))
        elif tinfo.get("in_grace_period"):
            sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
            self._status_var.set(f"Ân hạn {sec}s")
            self._detail_var.set("Hãy lưu bài ngay trước khi máy tạm khóa")
        else:
            self._status_var.set(format_duration_vi(tinfo.get("remaining_sec")))
            self._detail_var.set(f"Khung giờ cho phép hôm nay: {windows}")

    def _process_ui_queue(self) -> None:
        if self._root is None or self._shutting_down:
            return
        while True:
            try:
                action, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break

            if action == "status":
                self._latest_status = payload
                new_state, tooltip = compute_icon_state(payload)
                self._update_labels()
                if self._icon is not None:
                    self._icon.title = tooltip
                    if new_state != self._current_state:
                        self._current_state = new_state
                        self._icon.icon = create_tray_icon_image(new_state)

            elif action == "connection":
                ok, _msg = payload
                if not ok and self._detail_var is not None:
                    self._detail_var.set("Đang thử kết nối lại tới OGK-Agent...")

            elif action == "show_window":
                self._root.deiconify()
                self._root.lift()
                try:
                    self._root.focus_force()
                except Exception:
                    pass

            elif action == "open_parent_web":
                webbrowser.open(f"{self.backend.server_url}/dashboard")

            elif action == "open_child_web":
                open_incognito_url(f"{self.backend.server_url}/login")

            elif action == "notification":
                self._handle_notification_ui(payload)

            elif action == "request_feedback":
                show_request_feedback_dialog(self._root, payload)

            elif action == "open_time":
                show_time_status_dialog(
                    self._root,
                    self._latest_status or {},
                    on_request_extra_time=lambda: show_extra_time_request_dialog(self._root, self.ipc_client),
                    on_open_transparency=lambda: open_transparency_window(self._root, self.ipc_client),
                )

            elif action == "open_transparency":
                open_transparency_window(self._root, self.ipc_client)

            elif action == "open_extra_time":
                show_extra_time_request_dialog(self._root, self.ipc_client)

            elif action == "open_false_positive":
                show_false_positive_dialog(self._root, self.ipc_client, initial_subject=str(payload or ""))

            elif action == "open_enroll":
                show_enrollment_dialog(self._root, self.ipc_client)

            elif action == "quit":
                self.shutdown()
                return

        if self._root is not None and not self._shutting_down:
            self._root.after(200, self._process_ui_queue)

    def _handle_notification_ui(self, notif: dict[str, Any]) -> None:
        ntype = str(notif.get("type") or "")
        fmt = format_notification_vi(notif)
        if ntype in ("blocked_app", "blocked_domain"):
            show_block_explanation_dialog(
                self._root,
                notif,
                on_report_false_positive=lambda subj: show_false_positive_dialog(
                    self._root, self.ipc_client, initial_subject=subj
                ),
            )
            return
        if ntype == "quota_warning":
            show_quota_warning_dialog(
                self._root,
                notif,
                on_request_extra_time=lambda: show_extra_time_request_dialog(self._root, self.ipc_client),
            )
            return
        if ntype == "grace_period":
            show_grace_period_dialog(
                self._root,
                grace_seconds=int(round(float(notif.get("grace_remaining_sec") or 60))),
                rule_author=fmt["rule_author"],
                on_request_extra_time=lambda: show_extra_time_request_dialog(self._root, self.ipc_client),
            )
            return
        self._notify_balloon(fmt["title"], fmt["reason"])

    def run(self) -> int:
        import tkinter as tk

        self._root = tk.Tk()
        self._build_main_window()

        try:
            self._icon = self._build_pystray_icon()
            self._icon.run_detached()
        except Exception as exc:
            logger.error("Không thể hiển thị biểu tượng Tray UI (F5): %s", exc)
            self._icon = None

        self._notify_balloon("KidGuard All-in-One", "Đã khởi động Server, Agent và giao diện minh bạch (NT1).")
        self.controller.set_tray_visible(True, send_immediately=False)
        self.controller.start()

        self._root.after(200, self._process_ui_queue)
        try:
            self._root.mainloop()
        finally:
            self.shutdown()
        return 0

    def shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        try:
            self.controller.set_tray_visible(False, send_immediately=True)
        except Exception:
            pass
        self.controller.stop()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
            self._icon = None
        if self._root is not None:
            try:
                self._root.quit()
                self._root.destroy()
            except Exception:
                pass
            self._root = None
        self.ipc_client.close()
        self.backend.stop()


def _run_backend_check(server_port: int, ipc_port: int) -> int:
    """Kiểm thử tự động: khởi động AllInOneBackend, gọi /health & /ipc/status rồi tắt sạch."""
    import tempfile

    import httpx

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        data_dir = tmp_root / "agent_data"
        os.environ["KIDGUARD_AGENT_DATA_DIR"] = str(data_dir)
        os.environ["DATABASE_URL"] = f"sqlite:///{(tmp_root / 'check.db').as_posix()}"

        backend = AllInOneBackend(
            runtime_root=tmp_root,
            server_port=server_port,
            ipc_port=ipc_port,
            enable_dns=False,
        )
        try:
            backend.start()
            with httpx.Client(verify=False, timeout=5.0) as client:
                r_health = client.get(f"{backend.server_url}/health")
                assert r_health.status_code == 200 and r_health.json().get("status") == "ok"

                ipc_token = backend.ipc_token_path.read_text(encoding="utf-8").strip()
                r_ipc = client.get(
                    f"http://{backend.ipc_host}:{backend.ipc_port}/ipc/status",
                    headers={"Authorization": f"Bearer {ipc_token}"},
                )
                assert r_ipc.status_code == 200 and r_ipc.json().get("running") is True
            print(
                json.dumps(
                    {
                        "ok": True,
                        "server_mode": backend.server_mode,
                        "server_url": backend.server_url,
                        "agent_mode": backend.agent_mode,
                        "ipc_port": backend.ipc_port,
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        finally:
            backend.stop()
            try:
                from server.database import engine as server_engine

                server_engine.dispose()
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="KidGuard (OpenGuard Kids) All-in-One Desktop App")
    parser.add_argument("--server-port", type=int, default=None)
    parser.add_argument("--ipc-port", type=int, default=None)
    parser.add_argument("--no-dns", action="store_true", help="Không bind DNS Proxy port 53.")
    parser.add_argument(
        "--check-backend",
        action="store_true",
        help="Chế độ kiểm thử nhanh backend (khởi động /health + /ipc/status rồi tắt sạch).",
    )
    args = parser.parse_args(argv)

    if args.check_backend:
        sp = args.server_port or 18443
        ip = args.ipc_port or 18766
        return _run_backend_check(sp, ip)

    data_dir = choose_agent_data_dir()
    log_path = _setup_logging(data_dir)
    logger.info("Khởi động KidGuard Desktop App (log: %s)", log_path)

    try:
        backend = AllInOneBackend(
            runtime_root=RUNTIME_ROOT,
            server_port=args.server_port,
            ipc_port=args.ipc_port,
            enable_dns=not args.no_dns,
        )
        backend.start()
        app = KidGuardDesktopApp(backend)
        return app.run()
    except Exception as exc:
        logger.exception("Lỗi nghiêm trọng khi khởi động KidGuard Desktop App.")
        try:
            import tkinter as tk
            from tkinter import messagebox

            err_root = tk.Tk()
            err_root.withdraw()
            messagebox.showerror(
                "KidGuard — Lỗi khởi động",
                f"Không thể khởi động KidGuard Desktop App:\n{exc}\n\nXem log tại:\n{log_path}",
            )
            err_root.destroy()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
