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
    set_windows_app_id,
    show_block_explanation_dialog,
    show_enrollment_dialog,
    show_extra_time_request_dialog,
    show_false_positive_dialog,
    show_grace_period_dialog,
    show_parent_command_dialog,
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


DESKTOP_THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0B1120",
        "surface": "#131D33",
        "surface_alt": "#192642",
        "surface_hover": "#213254",
        "surface_press": "#17243D",
        "border": "#263554",
        "border_hover": "#38BDF8",
        "primary": "#2563EB",
        "primary_hover": "#1D4ED8",
        "primary_press": "#1E40AF",
        "primary_badge": "#3B82F6",
        "on_primary": "#FFFFFF",
        "on_primary_sub": "#DBEAFE",
        "accent": "#38BDF8",
        "accent_bg": "#122B44",
        "success": "#34D399",
        "success_bg": "#10302B",
        "warning": "#FBBF24",
        "warning_bg": "#332712",
        "danger": "#F87171",
        "danger_fill": "#DC2626",
        "danger_hover": "#B91C1C",
        "danger_press": "#991B1B",
        "danger_bg": "#341820",
        "text": "#F8FAFC",
        "text_secondary": "#CBD5E1",
        "muted": "#94A3B8",
        "track": "#1E2D4A",
        "focus_ring": "#38BDF8",
    },
    "light": {
        "bg": "#F1F5F9",
        "surface": "#FFFFFF",
        "surface_alt": "#F8FAFC",
        "surface_hover": "#EFF6FF",
        "surface_press": "#DBEAFE",
        "border": "#DCE5F2",
        "border_hover": "#2563EB",
        "primary": "#2563EB",
        "primary_hover": "#1D4ED8",
        "primary_press": "#1E40AF",
        "primary_badge": "#3B82F6",
        "on_primary": "#FFFFFF",
        "on_primary_sub": "#DBEAFE",
        "accent": "#0284C7",
        "accent_bg": "#E0F2FE",
        "success": "#059669",
        "success_bg": "#DCFCE7",
        "warning": "#B45309",
        "warning_bg": "#FEF3C7",
        "danger": "#DC2626",
        "danger_fill": "#DC2626",
        "danger_hover": "#B91C1C",
        "danger_press": "#991B1B",
        "danger_bg": "#FEE2E2",
        "text": "#0F172A",
        "text_secondary": "#334155",
        "muted": "#475569",
        "track": "#E2E8F0",
        "focus_ring": "#2563EB",
    },
}


def _enable_windows_hidpi() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def _apply_windows_titlebar_theme(win: Any, is_dark: bool) -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        win.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id()) or win.winfo_id()
        val = ctypes.c_int(1 if is_dark else 0)
        for attr in (20, 19):
            res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_int(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
            if res == 0:
                break
    except Exception:
        pass


def _detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = str(sock.getsockname()[0])
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def _draw_rounded_rect(
    canvas: Any,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    radius: float,
    **kwargs: Any,
) -> int:
    r = max(0.0, min(float(radius), (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    if r <= 0.5:
        return canvas.create_rectangle(x1, y1, x2, y2, **kwargs)
    points = [
        x1 + r, y1,
        x2 - r, y1,
        x2, y1,
        x2, y1 + r,
        x2, y2 - r,
        x2, y2,
        x2 - r, y2,
        x1 + r, y2,
        x1, y2,
        x1, y2 - r,
        x1, y1 + r,
        x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, **kwargs)


def _render_vector_icon(kind: str, size: int, color: str, *, accent: str | None = None) -> Any:
    """Vẽ icon vector 4× anti-aliased bằng Pillow (không dùng emoji) cho Tkinter."""
    from PIL import Image, ImageDraw, ImageTk

    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    w = max(2, int(round(s * 0.085)))
    m = int(round(s * 0.14))

    if kind == "shield":
        outer = [
            (s * 0.50, s * 0.06),
            (s * 0.88, s * 0.21),
            (s * 0.84, s * 0.58),
            (s * 0.50, s * 0.94),
            (s * 0.16, s * 0.58),
            (s * 0.12, s * 0.21),
        ]
        draw.polygon(outer, fill=color)
        inner_fill = accent or "#1D4ED8"
        inner = [
            (s * 0.50, s * 0.16),
            (s * 0.78, s * 0.27),
            (s * 0.75, s * 0.56),
            (s * 0.50, s * 0.84),
            (s * 0.25, s * 0.56),
            (s * 0.22, s * 0.27),
        ]
        draw.polygon(inner, fill=inner_fill)
        draw.line(
            [(s * 0.34, s * 0.51), (s * 0.45, s * 0.63), (s * 0.67, s * 0.39)],
            fill="#FFFFFF",
            width=max(3, int(round(s * 0.095))),
            joint="curve",
        )
    elif kind == "sun":
        cx = cy = s * 0.5
        r_core = s * 0.18
        draw.ellipse((cx - r_core, cy - r_core, cx + r_core, cy + r_core), fill=color)
        import math

        for i in range(8):
            ang = i * math.pi / 4.0
            x1 = cx + math.cos(ang) * s * 0.29
            y1 = cy + math.sin(ang) * s * 0.29
            x2 = cx + math.cos(ang) * s * 0.42
            y2 = cy + math.sin(ang) * s * 0.42
            draw.line((x1, y1, x2, y2), fill=color, width=w)
    elif kind == "moon":
        draw.ellipse((s * 0.16, s * 0.14, s * 0.86, s * 0.86), fill=color)
        draw.ellipse((s * 0.36, s * 0.06, s * 0.98, s * 0.68), fill=(0, 0, 0, 0))
    elif kind == "globe":
        draw.ellipse((m, m, s - m, s - m), outline=color, width=w)
        draw.ellipse((s * 0.34, m, s * 0.66, s - m), outline=color, width=max(2, w - 1))
        draw.line((m, s * 0.5, s - m, s * 0.5), fill=color, width=max(2, w - 1))
        draw.line((s * 0.20, s * 0.32, s * 0.80, s * 0.32), fill=color, width=max(1, w - 2))
        draw.line((s * 0.20, s * 0.68, s * 0.80, s * 0.68), fill=color, width=max(1, w - 2))
    elif kind == "child":
        # Đầu tròn + vai bo gọn tượng trưng cho hồ sơ trẻ em
        hr = s * 0.165
        draw.ellipse((s * 0.5 - hr, s * 0.15, s * 0.5 + hr, s * 0.15 + 2 * hr), outline=color, width=w)
        draw.arc((s * 0.18, s * 0.52, s * 0.82, s * 1.12), start=195, end=345, fill=color, width=w)
        draw.line((s * 0.20, s * 0.82, s * 0.80, s * 0.82), fill=color, width=w)
    elif kind == "clock":
        draw.ellipse((m, m, s - m, s - m), outline=color, width=w)
        draw.line((s * 0.5, s * 0.30, s * 0.5, s * 0.52, s * 0.67, s * 0.61), fill=color, width=w, joint="curve")
    elif kind == "chart":
        bw = s * 0.16
        bars = [
            (s * 0.17, s * 0.52, s * 0.83),
            (s * 0.42, s * 0.22, s * 0.83),
            (s * 0.67, s * 0.38, s * 0.83),
        ]
        for bx, by1, by2 in bars:
            draw.rounded_rectangle((bx, by1, bx + bw, by2), radius=s * 0.04, fill=color)
    elif kind == "plus_clock":
        draw.ellipse((m, m, s - m, s - m), outline=color, width=w)
        draw.line((s * 0.5, s * 0.32, s * 0.5, s * 0.68), fill=color, width=w)
        draw.line((s * 0.32, s * 0.5, s * 0.68, s * 0.5), fill=color, width=w)
    elif kind == "flag":
        draw.line((s * 0.24, s * 0.16, s * 0.24, s * 0.86), fill=color, width=w)
        draw.rounded_rectangle((s * 0.26, s * 0.18, s * 0.82, s * 0.54), radius=s * 0.06, outline=color, width=w)
    elif kind == "link":
        draw.rounded_rectangle((s * 0.12, s * 0.34, s * 0.56, s * 0.66), radius=s * 0.14, outline=color, width=w)
        draw.rounded_rectangle((s * 0.44, s * 0.34, s * 0.88, s * 0.66), radius=s * 0.14, outline=color, width=w)
        draw.line((s * 0.38, s * 0.50, s * 0.62, s * 0.50), fill=color, width=w)
    elif kind == "copy":
        draw.rounded_rectangle((s * 0.16, s * 0.14, s * 0.64, s * 0.68), radius=s * 0.08, outline=color, width=w)
        draw.rounded_rectangle((s * 0.36, s * 0.32, s * 0.84, s * 0.86), radius=s * 0.08, fill=accent or (0, 0, 0, 0), outline=color, width=w)
    elif kind == "check":
        draw.line(
            [(s * 0.18, s * 0.52), (s * 0.41, s * 0.74), (s * 0.84, s * 0.28)],
            fill=color,
            width=max(3, int(round(s * 0.11))),
            joint="curve",
        )
    elif kind == "minimize":
        draw.line((s * 0.20, s * 0.62, s * 0.80, s * 0.62), fill=color, width=max(3, int(round(s * 0.10))))
    elif kind == "power":
        draw.arc((s * 0.16, s * 0.20, s * 0.84, s * 0.88), start=310, end=230, fill=color, width=w)
        draw.line((s * 0.50, s * 0.12, s * 0.50, s * 0.48), fill=color, width=w)

    resample = getattr(Image, "Resampling", Image).LANCZOS
    out = img.resize((size, size), resample)
    return ImageTk.PhotoImage(out)


_MODERN_BUTTON_CLS: Any = None


def _get_modern_button_cls() -> Any:
    global _MODERN_BUTTON_CLS
    if _MODERN_BUTTON_CLS is not None:
        return _MODERN_BUTTON_CLS

    import tkinter as tk

    class _ModernButton(tk.Canvas):
        """Nút Canvas bo góc mượt có hover/press/focus bàn phím & icon vector anti-aliased."""

        def __init__(
            self,
            parent: Any,
            *,
            title: str,
            command: Any,
            subtitle: str = "",
            icon: Any = None,
            icon_bg: str | None = None,
            bg: str = "#131D33",
            hover_bg: str = "#213254",
            press_bg: str = "#17243D",
            fg: str = "#F8FAFC",
            sub_fg: str = "#94A3B8",
            border: str = "",
            hover_border: str = "",
            focus_ring: str = "#38BDF8",
            radius: int = 12,
            height: int = 48,
            width: int = 0,
            align: str = "left",
            title_font: tuple[Any, ...] = ("Segoe UI", 10, "bold"),
            sub_font: tuple[Any, ...] = ("Segoe UI", 8),
            parent_bg: str = "#0B1120",
        ) -> None:
            kwargs: dict[str, Any] = {
                "height": height,
                "bg": parent_bg,
                "highlightthickness": 0,
                "bd": 0,
                "cursor": "hand2",
                "takefocus": 1,
            }
            if width > 0:
                kwargs["width"] = width
            super().__init__(parent, **kwargs)
            self._title = title
            self._subtitle = subtitle
            self._command = command
            self._icon = icon
            self._icon_bg = icon_bg
            self._bg = bg
            self._hover_bg = hover_bg
            self._press_bg = press_bg
            self._fg = fg
            self._sub_fg = sub_fg
            self._border = border
            self._hover_border = hover_border or border
            self._focus_ring = focus_ring
            self._radius = radius
            self._align = align
            self._title_font = title_font
            self._sub_font = sub_font
            self._hovered = False
            self._pressed = False
            self._focused = False

            self.bind("<Configure>", lambda _e: self.redraw())
            self.bind("<Enter>", self._on_enter)
            self.bind("<Leave>", self._on_leave)
            self.bind("<ButtonPress-1>", self._on_press)
            self.bind("<ButtonRelease-1>", self._on_release)
            self.bind("<FocusIn>", self._on_focus_in)
            self.bind("<FocusOut>", self._on_focus_out)
            self.bind("<Return>", lambda _e: self._invoke())
            self.bind("<space>", lambda _e: self._invoke())

        def _on_enter(self, _e: Any) -> None:
            self._hovered = True
            self.redraw()

        def _on_leave(self, _e: Any) -> None:
            self._hovered = False
            self._pressed = False
            self.redraw()

        def _on_press(self, _e: Any) -> None:
            self._pressed = True
            self.redraw()

        def _on_release(self, event: Any) -> None:
            was_pressed = self._pressed
            self._pressed = False
            self.redraw()
            if was_pressed and 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height():
                self._invoke()

        def _on_focus_in(self, _e: Any) -> None:
            self._focused = True
            self.redraw()

        def _on_focus_out(self, _e: Any) -> None:
            self._focused = False
            self.redraw()

        def _invoke(self) -> None:
            if callable(self._command):
                self._command()

        def set_appearance(
            self,
            *,
            title: str | None = None,
            subtitle: str | None = None,
            icon: Any = None,
            icon_bg: str | None = None,
            bg: str | None = None,
            hover_bg: str | None = None,
            press_bg: str | None = None,
            fg: str | None = None,
            sub_fg: str | None = None,
            border: str | None = None,
            hover_border: str | None = None,
        ) -> None:
            if title is not None:
                self._title = title
            if subtitle is not None:
                self._subtitle = subtitle
            if icon is not None:
                self._icon = icon
            if icon_bg is not None:
                self._icon_bg = icon_bg
            if bg is not None:
                self._bg = bg
            if hover_bg is not None:
                self._hover_bg = hover_bg
            if press_bg is not None:
                self._press_bg = press_bg
            if fg is not None:
                self._fg = fg
            if sub_fg is not None:
                self._sub_fg = sub_fg
            if border is not None:
                self._border = border
            if hover_border is not None:
                self._hover_border = hover_border
            self.redraw()

        def redraw(self) -> None:
            w = self.winfo_width()
            h = self.winfo_height()
            if w <= 4 or h <= 4:
                return
            self.delete("all")
            if self._pressed:
                fill = self._press_bg
            elif self._hovered:
                fill = self._hover_bg
            else:
                fill = self._bg

            if self._focused:
                outline = self._focus_ring
                ow = 2
            else:
                outline = self._hover_border if self._hovered else self._border
                ow = 1 if outline else 0

            pad = 1.5 if ow >= 2 else 1.0
            _draw_rounded_rect(
                self,
                pad,
                pad,
                w - pad,
                h - pad,
                self._radius,
                fill=fill,
                outline=outline,
                width=ow,
            )

            cy = h / 2.0
            if self._align == "center":
                if self._icon is not None:
                    # Đo rộng text để căn giữa icon + chữ cân đối
                    tid = self.create_text(0, -100, text=self._title, font=self._title_font, anchor="w")
                    bbox = self.bbox(tid)
                    self.delete(tid)
                    text_w = (bbox[2] - bbox[0]) if bbox else 60
                    iw = self._icon.width()
                    gap = 6
                    start_x = (w - (iw + gap + text_w)) / 2.0
                    self.create_image(start_x + iw / 2.0, cy, image=self._icon)
                    self.create_text(start_x + iw + gap, cy, text=self._title, font=self._title_font, fill=self._fg, anchor="w")
                else:
                    self.create_text(w / 2.0, cy, text=self._title, font=self._title_font, fill=self._fg, anchor="center")
                return

            x = 12.0
            if self._icon is not None:
                if self._icon_bg:
                    badge_sz = min(32.0, h - 16.0)
                    bx1 = x
                    by1 = cy - badge_sz / 2.0
                    _draw_rounded_rect(
                        self,
                        bx1,
                        by1,
                        bx1 + badge_sz,
                        by1 + badge_sz,
                        max(7, int(badge_sz * 0.28)),
                        fill=self._icon_bg,
                        outline="",
                        width=0,
                    )
                    self.create_image(bx1 + badge_sz / 2.0, cy, image=self._icon)
                    x = bx1 + badge_sz + 10.0
                else:
                    iw = self._icon.width()
                    self.create_image(x + iw / 2.0, cy, image=self._icon)
                    x += iw + 9.0

            if self._subtitle:
                self.create_text(x, cy - 8.0, text=self._title, font=self._title_font, fill=self._fg, anchor="w")
                self.create_text(x, cy + 9.0, text=self._subtitle, font=self._sub_font, fill=self._sub_fg, anchor="w")
            else:
                self.create_text(x, cy, text=self._title, font=self._title_font, fill=self._fg, anchor="w")

    _MODERN_BUTTON_CLS = _ModernButton
    return _ModernButton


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
        self._icon_refs: list[Any] = []
        self._lan_ip = _detect_lan_ip()
        self._copy_reset_job: Any = None

        self._hero_canvas: Any = None
        self._chip_canvases: list[Any] = []
        self._copy_btn: Any = None
        self._enroll_btn: Any = None
        self._hero_state: dict[str, Any] = {
            "timer_text": "Đang kết nối...",
            "timer_color": "#34D399",
            "detail_text": "Chờ tín hiệu từ OGK-Agent",
            "pill_text": "Đang nối",
            "pill_color": "#FBBF24",
            "pill_bg": "#332712",
            "progress": 0.0,
            "bar_color": "#34D399",
        }
        self._pair_chip_state: tuple[str, str] = ("Đang nối", "#FBBF24")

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

    def _theme(self) -> dict[str, str]:
        return DESKTOP_THEMES["dark" if get_theme_name() == "dark" else "light"]

    def _vec_icon(self, kind: str, size: int, color: str, *, accent: str | None = None) -> Any:
        ico = _render_vector_icon(kind, size, color, accent=accent)
        self._icon_refs.append(ico)
        return ico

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
                self._root.iconbitmap(default=str(icon_file))
            except Exception:
                pass

    def _build_main_window(self) -> None:
        import tkinter as tk

        t = self._theme()
        is_dark = get_theme_name() == "dark"
        ModernButton = _get_modern_button_cls()
        self._icon_refs.clear()
        self._chip_canvases = []
        if self._copy_reset_job is not None and self._root is not None:
            try:
                self._root.after_cancel(self._copy_reset_job)
            except Exception:
                pass
            self._copy_reset_job = None

        root = self._root
        for child in root.winfo_children():
            if not isinstance(child, tk.Toplevel):
                child.destroy()

        screen_h = root.winfo_screenheight()
        win_w = 480

        root.title("KidGuard · All-in-One")
        root.configure(bg=t["bg"])
        root.resizable(False, False)
        self._apply_window_icon()
        _apply_windows_titlebar_theme(root, is_dark)
        # Bấm X chỉ thu gọn xuống khay hệ thống để đảm bảo biểu tượng luôn hiện (NT1)
        root.protocol("WM_DELETE_WINDOW", self._minimize_to_tray)

        # --- Header ---
        header = tk.Frame(root, bg=t["bg"], padx=20, pady=10)
        header.pack(fill="x")

        brand = tk.Frame(header, bg=t["bg"])
        brand.pack(side="left")
        shield_ico = self._vec_icon("shield", 34, t["primary"], accent="#0284C7" if is_dark else "#1D4ED8")
        tk.Label(brand, image=shield_ico, bg=t["bg"], bd=0).pack(side="left", padx=(0, 10))
        title_box = tk.Frame(brand, bg=t["bg"])
        title_box.pack(side="left")
        tk.Label(
            title_box,
            text="KidGuard",
            font=("Segoe UI", 15, "bold"),
            fg=t["text"],
            bg=t["bg"],
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="Đồng hành minh bạch · NT1",
            font=("Segoe UI", 8),
            fg=t["muted"],
            bg=t["bg"],
        ).pack(anchor="w")

        theme_icon = self._vec_icon("sun" if is_dark else "moon", 14, t["text"])
        theme_btn = ModernButton(
            header,
            title="Sáng" if is_dark else "Tối",
            command=self._toggle_theme,
            icon=theme_icon,
            bg=t["surface"],
            hover_bg=t["surface_hover"],
            press_bg=t["surface_press"],
            fg=t["text"],
            border=t["border"],
            hover_border=t["border_hover"],
            focus_ring=t["focus_ring"],
            radius=15,
            height=30,
            width=82,
            align="center",
            title_font=("Segoe UI", 8, "bold"),
            parent_bg=t["bg"],
        )
        theme_btn.pack(side="right", pady=2)

        body = tk.Frame(root, bg=t["bg"], padx=20)
        body.pack(fill="both", expand=True)

        # --- Hero Quota Card (bo góc + thanh tiến độ + status pill) ---
        hero_cv = tk.Canvas(
            body,
            height=122,
            bg=t["bg"],
            highlightthickness=0,
            bd=0,
        )
        hero_cv.pack(fill="x", pady=(0, 8))
        hero_cv.bind("<Configure>", lambda _e: self._draw_hero_card())
        self._hero_canvas = hero_cv

        # --- Dải 3 thẻ trạng thái trực tiếp ---
        status_row = tk.Frame(body, bg=t["bg"])
        status_row.pack(fill="x", pady=(0, 10))
        for col in range(3):
            status_row.columnconfigure(col, weight=1, uniform="st")

        srv_lbl = f":{self.backend.server_port} " + ("Sẵn có" if self.backend.server_mode == "external" else "TLS")
        agt_lbl = "Win Service" if self.backend.agent_mode == "service" else "Cục bộ"

        self._make_status_chip(status_row, 0, "SERVER HTTPS", srv_lbl, t["success"])
        self._make_status_chip(status_row, 1, "AGENT", agt_lbl, t["accent"])
        self._make_status_chip(status_row, 2, "THIẾT BỊ", self._pair_chip_state[0], self._pair_chip_state[1])

        # --- Nhóm Quản lý & Minh bạch trên Web ---
        tk.Label(
            body,
            text="QUẢN LÝ & MINH BẠCH TRÊN WEB",
            font=("Segoe UI", 7, "bold"),
            fg=t["muted"],
            bg=t["bg"],
        ).pack(anchor="w", pady=(0, 4))

        globe_ico = self._vec_icon("globe", 18, "#FFFFFF")
        ModernButton(
            body,
            title="Mở Dashboard Phụ huynh",
            subtitle="Lịch 7×48, lệnh khẩn < 5s & báo cáo",
            command=lambda: self._ui_queue.put(("open_parent_web", None)),
            icon=globe_ico,
            icon_bg=t["primary_badge"],
            bg=t["primary"],
            hover_bg=t["primary_hover"],
            press_bg=t["primary_press"],
            fg=t["on_primary"],
            sub_fg=t["on_primary_sub"],
            border="",
            hover_border="",
            focus_ring=t["focus_ring"],
            radius=12,
            height=50,
            title_font=("Segoe UI", 10, "bold"),
            sub_font=("Segoe UI", 8),
            parent_bg=t["bg"],
        ).pack(fill="x", pady=(0, 5))

        child_ico = self._vec_icon("child", 18, t["success"])
        ModernButton(
            body,
            title="Mở Giao diện Trẻ (Ẩn danh)",
            subtitle="Chỉ xem báo cáo NT5 · không đè phiên phụ huynh",
            command=lambda: self._ui_queue.put(("open_child_web", None)),
            icon=child_ico,
            icon_bg=t["success_bg"],
            bg=t["surface"],
            hover_bg=t["surface_hover"],
            press_bg=t["surface_press"],
            fg=t["text"],
            sub_fg=t["muted"],
            border=t["border"],
            hover_border=t["border_hover"],
            focus_ring=t["focus_ring"],
            radius=12,
            height=46,
            title_font=("Segoe UI", 9, "bold"),
            sub_font=("Segoe UI", 8),
            parent_bg=t["bg"],
        ).pack(fill="x", pady=(0, 5))

        # --- Thanh sao chép URL LAN cho Máy 2 ---
        lan_url = f"https://{self._lan_ip}:{self.backend.server_port}"
        lan_cv = tk.Canvas(body, height=34, bg=t["bg"], highlightthickness=0, bd=0)
        lan_cv.pack(fill="x", pady=(0, 10))
        lan_cv.bind(
            "<Configure>",
            lambda _e, c=lan_cv, u=lan_url: self._draw_lan_bar(c, u),
        )

        copy_ico = self._vec_icon("copy", 13, t["accent"], accent=t["surface"])
        self._copy_btn = ModernButton(
            lan_cv,
            title="Sao chép",
            command=self._copy_lan_url,
            icon=copy_ico,
            bg=t["surface"],
            hover_bg=t["surface_hover"],
            press_bg=t["surface_press"],
            fg=t["accent"],
            border=t["border"],
            hover_border=t["accent"],
            focus_ring=t["focus_ring"],
            radius=8,
            height=24,
            width=88,
            align="center",
            title_font=("Segoe UI", 8, "bold"),
            parent_bg=t["surface_alt"],
        )

        # --- Bảng điều khiển trẻ em 2x2 ---
        tk.Label(
            body,
            text="BẢNG ĐIỀU KHIỂN DÀNH CHO TRẺ (NT1–NT5)",
            font=("Segoe UI", 7, "bold"),
            fg=t["muted"],
            bg=t["bg"],
        ).pack(anchor="w", pady=(0, 4))

        grid = tk.Frame(body, bg=t["bg"])
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1, uniform="tile")
        grid.columnconfigure(1, weight=1, uniform="tile")

        tiles = [
            ("clock", t["accent"], t["accent_bg"], "Thời gian", "Hạn mức & khung giờ", "open_time", None, 0, 0),
            ("chart", t["success"], t["success_bg"], "Hôm nay dùng gì", "Biểu đồ & nhật ký NT5", "open_transparency", None, 0, 1),
            ("plus_clock", t["warning"], t["warning_bg"], "Xin thêm giờ", "Gửi yêu cầu phụ huynh", "open_extra_time", None, 1, 0),
            ("flag", t["danger"], t["danger_bg"], "Báo chặn nhầm", "Nhờ mở lại trang học", "open_false_positive", "", 1, 1),
        ]
        for ik, ic, ibg, lbl, sub, act, arg, r, c in tiles:
            ico = self._vec_icon(ik, 17, ic)
            btn = ModernButton(
                grid,
                title=lbl,
                subtitle=sub,
                command=lambda a=act, p=arg: self._ui_queue.put((a, p)),
                icon=ico,
                icon_bg=ibg,
                bg=t["surface"],
                hover_bg=t["surface_hover"],
                press_bg=t["surface_press"],
                fg=t["text"],
                sub_fg=t["muted"],
                border=t["border"],
                hover_border=t["border_hover"],
                focus_ring=t["focus_ring"],
                radius=12,
                height=54,
                title_font=("Segoe UI", 9, "bold"),
                sub_font=("Segoe UI", 7),
                parent_bg=t["bg"],
            )
            btn.grid(row=r, column=c, sticky="nsew", padx=(0 if c == 0 else 4, 4 if c == 0 else 0), pady=3)

        # --- Nút ghép đôi thiết bị ---
        link_ico = self._vec_icon("link", 16, t["accent"])
        self._enroll_btn = ModernButton(
            body,
            title="Ghép đôi thiết bị (nhập mã 8 ký tự)",
            command=lambda: self._ui_queue.put(("open_enroll", None)),
            icon=link_ico,
            bg=t["accent_bg"],
            hover_bg=t["surface_hover"],
            press_bg=t["surface_press"],
            fg=t["accent"],
            border=t["accent"],
            hover_border=t["border_hover"],
            focus_ring=t["focus_ring"],
            radius=11,
            height=40,
            align="center",
            title_font=("Segoe UI", 9, "bold"),
            parent_bg=t["bg"],
        )
        self._enroll_btn.pack(fill="x", pady=(6, 8))

        # --- Footer ---
        footer = tk.Frame(body, bg=t["bg"])
        footer.pack(fill="x", pady=(0, 10))
        footer.columnconfigure(0, weight=1, uniform="ft")
        footer.columnconfigure(1, weight=1, uniform="ft")

        min_ico = self._vec_icon("minimize", 14, t["text_secondary"])
        ModernButton(
            footer,
            title="Thu gọn xuống khay",
            command=self._minimize_to_tray,
            icon=min_ico,
            bg=t["surface_alt"],
            hover_bg=t["surface_hover"],
            press_bg=t["surface_press"],
            fg=t["text_secondary"],
            border=t["border"],
            hover_border=t["border_hover"],
            focus_ring=t["focus_ring"],
            radius=10,
            height=36,
            align="center",
            title_font=("Segoe UI", 8, "bold"),
            parent_bg=t["bg"],
        ).grid(row=0, column=0, sticky="nsew", padx=(0, 4))

        pwr_ico = self._vec_icon("power", 14, "#FFFFFF")
        ModernButton(
            footer,
            title="Tắt KidGuard",
            command=lambda: self._ui_queue.put(("quit", None)),
            icon=pwr_ico,
            bg=t["danger_fill"],
            hover_bg=t["danger_hover"],
            press_bg=t["danger_press"],
            fg="#FFFFFF",
            border="",
            hover_border="",
            focus_ring=t["focus_ring"],
            radius=10,
            height=36,
            align="center",
            title_font=("Segoe UI", 8, "bold"),
            parent_bg=t["bg"],
        ).grid(row=0, column=1, sticky="nsew", padx=(4, 0))

        self._update_labels()
        root.update_idletasks()
        req_h = root.winfo_reqheight()
        win_h = min(max(620, screen_h - 48), max(680, req_h + 14))
        _center_window(root, win_w, win_h)
        root.deiconify()
        root.lift()

    def _draw_lan_bar(self, canvas: Any, url: str) -> None:
        if canvas is None or not canvas.winfo_exists():
            return
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        if w <= 10 or h <= 10:
            return
        t = self._theme()
        canvas.delete("all")
        _draw_rounded_rect(canvas, 1, 1, w - 1, h - 1, 10, fill=t["surface_alt"], outline=t["border"], width=1)
        lbl_id = canvas.create_text(12, h / 2.0, text="LAN:", font=("Segoe UI", 8, "bold"), fill=t["muted"], anchor="w")
        bbox = canvas.bbox(lbl_id)
        url_x = (bbox[2] + 8) if bbox else 48
        canvas.create_text(url_x, h / 2.0, text=url, font=("Consolas", 8, "bold"), fill=t["text_secondary"], anchor="w")
        if self._copy_btn is not None and self._copy_btn.winfo_exists():
            canvas.create_window(w - 6, h / 2.0, window=self._copy_btn, anchor="e")

    def _copy_lan_url(self) -> None:
        if self._root is None:
            return
        url = f"https://{self._lan_ip}:{self.backend.server_port}"
        try:
            self._root.clipboard_clear()
            self._root.clipboard_append(url)
            self._root.update_idletasks()
        except Exception:
            pass
        t = self._theme()
        if self._copy_btn is not None and self._copy_btn.winfo_exists():
            chk_ico = self._vec_icon("check", 13, t["success"])
            self._copy_btn.set_appearance(title="Đã chép", icon=chk_ico, fg=t["success"], border=t["success"])
        if self._copy_reset_job is not None:
            try:
                self._root.after_cancel(self._copy_reset_job)
            except Exception:
                pass
        self._copy_reset_job = self._root.after(2000, self._reset_copy_btn)

    def _reset_copy_btn(self) -> None:
        self._copy_reset_job = None
        if self._copy_btn is None or not self._copy_btn.winfo_exists():
            return
        t = self._theme()
        cpy_ico = self._vec_icon("copy", 13, t["accent"], accent=t["surface"])
        self._copy_btn.set_appearance(title="Sao chép", icon=cpy_ico, fg=t["accent"], border=t["border"])

    def _draw_hero_card(self) -> None:
        cv = self._hero_canvas
        if cv is None or not cv.winfo_exists():
            return
        w = cv.winfo_width()
        h = cv.winfo_height()
        if w <= 10 or h <= 10:
            return
        t = self._theme()
        hs = self._hero_state
        cv.delete("all")

        _draw_rounded_rect(cv, 1, 1, w - 1, h - 1, 16, fill=t["surface"], outline=t["border"], width=1)
        # Nhãn nhỏ phía trên
        cv.create_text(16, 22, text="THỜI GIAN CÒN LẠI HÔM NAY", font=("Segoe UI", 7, "bold"), fill=t["muted"], anchor="w")

        # Status pill badge ở góc trên phải
        pill_text = f"● {hs['pill_text']}"
        tid = cv.create_text(0, -100, text=pill_text, font=("Segoe UI", 7, "bold"), anchor="w")
        bbox = cv.bbox(tid)
        cv.delete(tid)
        pw = ((bbox[2] - bbox[0]) if bbox else 60) + 16
        ph = 20
        px2 = w - 14
        px1 = px2 - pw
        _draw_rounded_rect(cv, px1, 12, px2, 12 + ph, 10, fill=hs["pill_bg"], outline="", width=0)
        cv.create_text((px1 + px2) / 2.0, 12 + ph / 2.0, text=pill_text, font=("Segoe UI", 7, "bold"), fill=hs["pill_color"], anchor="center")

        # Đồng hồ đếm lớn
        cv.create_text(16, 56, text=hs["timer_text"], font=("Segoe UI", 22, "bold"), fill=hs["timer_color"], anchor="w")

        # Thanh tiến độ bo tròn
        bx1, bx2, by1, by2 = 16, w - 16, 80, 88
        _draw_rounded_rect(cv, bx1, by1, bx2, by2, 4, fill=t["track"], outline="", width=0)
        ratio = max(0.0, min(1.0, float(hs["progress"])))
        if ratio > 0.01:
            fw = max(8.0, (bx2 - bx1) * ratio)
            _draw_rounded_rect(cv, bx1, by1, bx1 + fw, by2, 4, fill=hs["bar_color"], outline="", width=0)

        # Dòng mô tả chi tiết
        cv.create_text(
            16,
            96,
            text=hs["detail_text"],
            font=("Segoe UI", 8),
            fill=t["muted"],
            anchor="nw",
            width=max(200, w - 32),
        )

    def _make_status_chip(self, parent: Any, col: int, label: str, value: str, color: str) -> None:
        import tkinter as tk

        t = self._theme()
        cv = tk.Canvas(parent, height=48, bg=t["bg"], highlightthickness=0, bd=0)
        padx = (0, 4) if col == 0 else ((4, 4) if col == 1 else (4, 0))
        cv.grid(row=0, column=col, sticky="nsew", padx=padx)
        data = {"label": label, "value": value, "color": color}
        cv._chip_data = data  # type: ignore[attr-defined]
        cv.bind("<Configure>", lambda _e, c=cv: self._draw_status_chip(c))
        self._chip_canvases.append(cv)

    def _draw_status_chip(self, cv: Any) -> None:
        if cv is None or not cv.winfo_exists():
            return
        w = cv.winfo_width()
        h = cv.winfo_height()
        if w <= 6 or h <= 6:
            return
        t = self._theme()
        d = cv._chip_data
        cv.delete("all")
        _draw_rounded_rect(cv, 1, 1, w - 1, h - 1, 11, fill=t["surface"], outline=t["border"], width=1)
        cv.create_text(10, 15, text=d["label"], font=("Segoe UI", 7, "bold"), fill=t["muted"], anchor="w")
        cv.create_oval(10, 29, 17, 36, fill=d["color"], outline="")
        cv.create_text(22, 32.5, text=d["value"], font=("Segoe UI", 8, "bold"), fill=t["text"], anchor="w")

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
        t = self._theme()
        st = self._latest_status
        paired = False

        if not st:
            self._hero_state = {
                "timer_text": "Đang kết nối...",
                "timer_color": t["text"],
                "detail_text": "Chờ tín hiệu từ OGK-Agent cục bộ",
                "pill_text": "Đang nối",
                "pill_color": t["warning"],
                "pill_bg": t["warning_bg"],
                "progress": 0.0,
                "bar_color": t["warning"],
            }
            self._pair_chip_state = ("Đang nối", t["warning"])
        elif not st.get("paired"):
            self._hero_state = {
                "timer_text": "Chưa ghép đôi",
                "timer_color": t["warning"],
                "detail_text": "Mở Dashboard Phụ huynh tạo mã 8 ký tự, rồi bấm 'Ghép đôi thiết bị' bên dưới.",
                "pill_text": "Chưa ghép",
                "pill_color": t["warning"],
                "pill_bg": t["warning_bg"],
                "progress": 0.0,
                "bar_color": t["warning"],
            }
            self._pair_chip_state = ("Chưa ghép", t["warning"])
        else:
            paired = True
            self._pair_chip_state = ("Đã ghép", t["success"])
            tinfo = st.get("time") or {}
            windows = ", ".join(tinfo.get("today_allowed_windows") or ["07:00 - 21:00"])
            if tinfo.get("locked"):
                self._hero_state = {
                    "timer_text": "Đang tạm khóa",
                    "timer_color": t["danger"],
                    "detail_text": str(tinfo.get("lock_reason") or "Đã hết hạn mức hôm nay"),
                    "pill_text": "Tạm khóa",
                    "pill_color": t["danger"],
                    "pill_bg": t["danger_bg"],
                    "progress": 0.0,
                    "bar_color": t["danger"],
                }
            elif tinfo.get("in_grace_period"):
                sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
                self._hero_state = {
                    "timer_text": f"Ân hạn {sec}s",
                    "timer_color": t["warning"],
                    "detail_text": "Hãy lưu bài ngay trước khi máy tạm khóa (F1)",
                    "pill_text": "Ân hạn",
                    "pill_color": t["warning"],
                    "pill_bg": t["warning_bg"],
                    "progress": max(0.0, min(1.0, sec / 60.0)),
                    "bar_color": t["warning"],
                }
            else:
                rem_sec = float(tinfo.get("remaining_sec") or 0.0)
                lim_sec = max(1.0, float(tinfo.get("limit_sec") or 0.0))
                ratio = max(0.0, min(1.0, rem_sec / lim_sec)) if tinfo.get("limit_sec") else 1.0
                bar_col = t["success"] if ratio > 0.25 else (t["warning"] if ratio > 0.1 else t["danger"])
                self._hero_state = {
                    "timer_text": format_duration_vi(rem_sec),
                    "timer_color": bar_col,
                    "detail_text": f"Khung giờ hôm nay: {windows}",
                    "pill_text": "Đang bảo vệ",
                    "pill_color": t["success"],
                    "pill_bg": t["success_bg"],
                    "progress": ratio,
                    "bar_color": bar_col,
                }

        self._draw_hero_card()
        if len(self._chip_canvases) >= 3:
            chip = self._chip_canvases[2]
            if chip.winfo_exists():
                chip._chip_data = {"label": "THIẾT BỊ", "value": self._pair_chip_state[0], "color": self._pair_chip_state[1]}
                self._draw_status_chip(chip)

        if self._enroll_btn is not None and self._enroll_btn.winfo_exists():
            if paired:
                link_ico = self._vec_icon("link", 16, t["text_secondary"])
                self._enroll_btn.set_appearance(
                    title="Đổi / ghép đôi thiết bị khác",
                    icon=link_ico,
                    bg=t["surface_alt"],
                    hover_bg=t["surface_hover"],
                    press_bg=t["surface_press"],
                    fg=t["text_secondary"],
                    border=t["border"],
                    hover_border=t["border_hover"],
                )
            else:
                link_ico = self._vec_icon("link", 16, t["accent"])
                self._enroll_btn.set_appearance(
                    title="Ghép đôi thiết bị (nhập mã 8 ký tự)",
                    icon=link_ico,
                    bg=t["accent_bg"],
                    hover_bg=t["surface_hover"],
                    press_bg=t["surface_press"],
                    fg=t["accent"],
                    border=t["accent"],
                    hover_border=t["border_hover"],
                )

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
                if not ok:
                    self._hero_state["detail_text"] = "Đang thử kết nối lại tới OGK-Agent..."
                    self._draw_hero_card()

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
        if ntype == "parent_command":
            if str(notif.get("command_type") or "") in ("add_15m", "unlock"):
                show_parent_command_dialog(self._root, notif)
                return
            self._notify_balloon(fmt["title"], fmt["reason"])
            return
        self._notify_balloon(fmt["title"], fmt["reason"])

    def run(self) -> int:
        _enable_windows_hidpi()
        set_windows_app_id("OpenGuardKids.KidGuard.Desktop")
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
