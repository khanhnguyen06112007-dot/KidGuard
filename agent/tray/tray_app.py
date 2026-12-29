"""[D1.1–D1.5] Ứng dụng Desktop & Khay hệ thống OGK-Agent — Tray UI (Sáng / Tối, dạng bảng điều khiển)."""

from __future__ import annotations

import argparse
import logging
import queue
import sys
from pathlib import Path
from typing import Any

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

from agent.service.time_enforcer import lock_active_user_session
from agent.tray.dialogs import (
    PALETTE,
    _center_window,
    apply_window_icon,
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
from agent.tray.ipc_client import (
    IPCClient,
    TrayController,
    format_duration_vi,
    format_notification_vi,
)
from agent.tray.transparency_ui import open_transparency_window

logger = logging.getLogger("ogk_agent.tray")


def _acquire_single_instance_mutex(name: str = "Local\\KidGuardTrayUI") -> int | None:
    """Giữ Named Mutex trên Windows để tránh mở 2 tiến trình Tray UI trùng lặp."""
    if sys.platform != "win32":
        return 0
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return 0
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(handle)
        return None
    return int(handle)


def _release_single_instance_mutex(handle: int | None) -> None:
    if sys.platform != "win32" or not handle:
        return
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(handle))
    except Exception:
        pass


STATE_COLORS: dict[str, str] = {
    "active": "#10B981",
    "warning": "#F59E0B",
    "locked": "#EF4444",
    "offline": "#64748B",
}


def create_tray_icon_image(state: str = "active", size: int = 64) -> Any:
    """Vẽ biểu tượng khiên KidGuard bằng Pillow."""
    from PIL import Image, ImageDraw

    color = STATE_COLORS.get(state, STATE_COLORS["active"])
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    shield = [
        (size * 0.50, size * 0.06),
        (size * 0.88, size * 0.20),
        (size * 0.84, size * 0.58),
        (size * 0.50, size * 0.94),
        (size * 0.16, size * 0.58),
        (size * 0.12, size * 0.20),
    ]
    draw.polygon(shield, fill=color, outline="#FFFFFF")
    draw.line(
        [
            (size * 0.30, size * 0.50),
            (size * 0.45, size * 0.65),
            (size * 0.72, size * 0.35),
        ],
        fill="#FFFFFF",
        width=max(4, size // 11),
        joint="curve",
    )
    return img


def compute_icon_state(status: dict[str, Any] | None) -> tuple[str, str]:
    """Tính màu icon và tooltip khay hệ thống."""
    if not status:
        return "offline", "KidGuard · Đang kết nối"
    if not status.get("paired"):
        return "offline", "KidGuard · Chưa ghép đôi"

    tinfo = status.get("time") or {}
    if tinfo.get("locked"):
        return "locked", "KidGuard · Đang khóa"
    if tinfo.get("in_grace_period"):
        sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
        return "warning", f"KidGuard · Ân hạn {sec}s"

    rem = float(tinfo.get("remaining_sec") or 0)
    if rem <= 600:
        return "warning", f"KidGuard · Còn {format_duration_vi(rem)}"
    return "active", f"KidGuard · Còn {format_duration_vi(rem)}"


class KidGuardTrayApp:
    """Ứng dụng khay hệ thống & bảng điều khiển tối giản cho trẻ."""

    def __init__(
        self,
        ipc_client: IPCClient | None = None,
        *,
        open_enroll_on_start: bool = False,
        open_transparency_on_start: bool = False,
        show_panel_on_start: bool | None = None,
    ) -> None:
        self.ipc_client = ipc_client or IPCClient()
        self.open_enroll_on_start = open_enroll_on_start
        self.open_transparency_on_start = open_transparency_on_start
        self.show_panel_on_start = (
            bool(show_panel_on_start)
            if show_panel_on_start is not None
            else (sys.platform != "win32")
        )
        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._root: Any = None
        self._icon: Any = None
        self._panel_status_var: Any = None
        self._panel_detail_var: Any = None
        self._current_state: str = "active"
        self._latest_status: dict[str, Any] | None = None
        self._instance_mutex: int | None = None

        self.controller = TrayController(
            self.ipc_client,
            heartbeat_interval_sec=5.0,
            poll_interval_sec=1.0,
            request_poll_interval_sec=8.0,
            lock_workstation_fn=lock_active_user_session,
            on_status=lambda st: self._ui_queue.put(("status", st)),
            on_notification=lambda n: self._ui_queue.put(("notification", n)),
            on_request_feedback=lambda fb: self._ui_queue.put(("request_feedback", fb)),
            on_connection_change=lambda ok, msg: self._ui_queue.put(("connection", (ok, msg))),
        )

    def _remaining_menu_label(self, _item: Any = None) -> str:
        st = self._latest_status
        if not st:
            return "Đang kết nối..."
        if not st.get("paired"):
            return "Chưa ghép đôi"
        tinfo = st.get("time") or {}
        if tinfo.get("locked"):
            return "Đang tạm khóa"
        if tinfo.get("in_grace_period"):
            sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
            return f"Ân hạn: {sec}s"
        return f"Còn lại: {format_duration_vi(tinfo.get('remaining_sec'))}"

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
            pystray.MenuItem(self._remaining_menu_label, lambda _i, _m: self._ui_queue.put(("open_time", None)), default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Hôm nay em đã dùng gì", lambda _i, _m: self._ui_queue.put(("open_transparency", None))),
            pystray.MenuItem("Xin thêm giờ", lambda _i, _m: self._ui_queue.put(("open_extra_time", None))),
            pystray.MenuItem("Con nghĩ trang này bị chặn nhầm", lambda _i, _m: self._ui_queue.put(("open_false_positive", ""))),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Ghép đôi thiết bị", lambda _i, _m: self._ui_queue.put(("open_enroll", None))),
            pystray.MenuItem("Mở bảng điều khiển", lambda _i, _m: self._ui_queue.put(("show_panel", None))),
            pystray.MenuItem("Tắt KidGuard...", lambda _i, _m: self._ui_queue.put(("confirm_quit", None))),
        )
        return pystray.Icon("KidGuard", create_tray_icon_image("active"), "KidGuard", menu)

    def _update_panel_labels(self) -> None:
        if self._panel_status_var is None or self._panel_detail_var is None:
            return
        st = self._latest_status
        if not st:
            self._panel_status_var.set("Đang kết nối...")
            self._panel_detail_var.set("Chờ dịch vụ OGK-Agent")
            return
        if not st.get("paired"):
            self._panel_status_var.set("Chưa ghép đôi")
            self._panel_detail_var.set("Bấm Ghép đôi để nhập mã 8 ký tự")
            return
        tinfo = st.get("time") or {}
        windows = ", ".join(tinfo.get("today_allowed_windows") or ["07:00 - 21:00"])
        if tinfo.get("locked"):
            self._panel_status_var.set("Đang khóa")
            self._panel_detail_var.set(str(tinfo.get("lock_reason") or "Hết giờ"))
        elif tinfo.get("in_grace_period"):
            sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
            self._panel_status_var.set(f"Ân hạn {sec}s")
            self._panel_detail_var.set("Hãy lưu bài ngay")
        else:
            self._panel_status_var.set(format_duration_vi(tinfo.get("remaining_sec")))
            self._panel_detail_var.set(f"Khung giờ: {windows}")

    def _build_control_panel(self) -> None:
        """Bảng điều khiển tối giản dạng thẻ nổi (Control Center) có nút đổi Sáng / Tối."""
        import tkinter as tk

        root = self._root
        for child in root.winfo_children():
            if not isinstance(child, tk.Toplevel):
                child.destroy()

        root.title("KidGuard")
        root.configure(bg=PALETTE["bg"])
        root.resizable(False, False)
        try:
            root.attributes("-alpha", 0.95)
        except Exception:
            pass
        _center_window(root, 360, 415)
        root.protocol("WM_DELETE_WINDOW", self._minimize_panel_to_tray)

        top = tk.Frame(root, bg=PALETTE["bg"], padx=18, pady=14)
        top.pack(fill="x")
        tk.Label(top, text="🛡️ KidGuard", font=("Segoe UI", 13, "bold"), fg=PALETTE["text"], bg=PALETTE["bg"]).pack(side="left")

        theme_lbl = "☀️ Sáng" if get_theme_name() == "dark" else "🌙 Tối"
        tk.Button(
            top,
            text=theme_lbl,
            command=self._toggle_panel_theme,
            bg=PALETTE["tile"],
            fg=PALETTE["text"],
            activebackground=PALETTE["primary"],
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            padx=10,
            pady=4,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(side="right")

        body = tk.Frame(root, bg=PALETTE["bg"], padx=18)
        body.pack(fill="both", expand=True)

        if self._panel_status_var is None:
            self._panel_status_var = tk.StringVar(value="Đang kết nối...")
        if self._panel_detail_var is None:
            self._panel_detail_var = tk.StringVar(value="Chờ dịch vụ OGK-Agent")

        hero = tk.Frame(body, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=14)
        hero.pack(fill="x", pady=(0, 12))
        tk.Label(hero, text="CÒN LẠI HÔM NAY", font=("Segoe UI", 8, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
        tk.Label(hero, textvariable=self._panel_status_var, font=("Segoe UI", 20, "bold"), fg=PALETTE["success"], bg=PALETTE["card"]).pack(anchor="w", pady=(2, 2))
        tk.Label(hero, textvariable=self._panel_detail_var, font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["card"], wraplength=290, justify="left").pack(anchor="w")

        # Lưới 2x2 kiểu Control Center
        grid = tk.Frame(body, bg=PALETTE["bg"])
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1, uniform="tile")
        grid.columnconfigure(1, weight=1, uniform="tile")

        tiles = [
            ("🕒\nThời gian", "open_time", None, 0, 0),
            ("📊\nHôm nay", "open_transparency", None, 0, 1),
            ("🙋\nXin thêm giờ", "open_extra_time", None, 1, 0),
            ("📢\nBáo chặn nhầm", "open_false_positive", "", 1, 1),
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
                pady=14,
                cursor="hand2",
            )
            btn.grid(row=r, column=c, sticky="nsew", padx=(0 if c == 0 else 5, 5 if c == 0 else 0), pady=5)

        tk.Button(
            body,
            text="🔗 Ghép đôi thiết bị (mã 8 ký tự)",
            command=lambda: self._ui_queue.put(("open_enroll", None)),
            bg=PALETTE["primary_dark"],
            fg="#FFFFFF",
            activebackground=PALETTE["primary"],
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            pady=9,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(fill="x", pady=(10, 6))

        tk.Button(
            body,
            text="Thu gọn xuống khay",
            command=self._minimize_panel_to_tray,
            bg=PALETTE["tile"],
            fg=PALETTE["muted"],
            relief="flat",
            bd=0,
            pady=6,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(fill="x")

        self._update_panel_labels()
        root.deiconify()
        root.lift()

    def _minimize_panel_to_tray(self) -> None:
        if self._root is not None:
            self._root.withdraw()
            self._notify_balloon(
                "KidGuard vẫn đang bảo vệ",
                "Nhấp vào biểu tượng khiên ở khay hệ thống để mở lại bảng điều khiển (NT1).",
            )

    def _confirm_quit(self) -> None:
        from tkinter import messagebox

        ok = messagebox.askyesno(
            "KidGuard — Xác nhận tắt",
            "Tắt KidGuard sẽ dừng bảo vệ và gửi cảnh báo tới phụ huynh (F5).\nBạn có chắc chắn muốn tắt?",
            parent=self._root,
        )
        if ok:
            self.shutdown()

    def _toggle_panel_theme(self) -> None:
        toggle_theme_name()
        self._build_control_panel()

    def _process_ui_queue(self) -> None:
        if self._root is None:
            return
        while True:
            try:
                action, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break

            if action == "status":
                self._latest_status = payload
                new_state, tooltip = compute_icon_state(payload)
                self._update_panel_labels()
                if self._icon is not None:
                    self._icon.title = tooltip
                    if new_state != self._current_state:
                        self._current_state = new_state
                        self._icon.icon = create_tray_icon_image(new_state)
                    try:
                        self._icon.update_menu()
                    except Exception:
                        pass

            elif action == "connection":
                ok, _msg = payload
                if not ok and self._panel_detail_var is not None:
                    self._panel_detail_var.set("Mất kết nối OGK-Agent")

            elif action == "show_panel":
                self._build_control_panel()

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

            elif action == "confirm_quit":
                self._confirm_quit()
                if self._root is None:
                    return

            elif action == "quit":
                self.shutdown()
                return

        if self._root is not None:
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
        """Khởi chạy Tray UI."""
        self._instance_mutex = _acquire_single_instance_mutex()
        if self._instance_mutex is None:
            logger.info("KidGuard Tray UI đã chạy sẵn; bỏ qua phiên trùng lặp.")
            return 0
        import tkinter as tk

        set_windows_app_id("OpenGuardKids.KidGuard.TrayUI")
        self._root = tk.Tk()
        apply_window_icon(self._root, as_default=True)
        if self.show_panel_on_start:
            self._build_control_panel()
        else:
            self._root.withdraw()

        if sys.platform == "win32":
            try:
                self._icon = self._build_pystray_icon()
                self._icon.run_detached()
            except Exception as exc:
                logger.error("Không thể hiển thị biểu tượng Tray UI (F5): %s", exc)
                self.controller.set_tray_visible(False, send_immediately=True)
                self._root.destroy()
                return 1
        else:
            try:
                self._icon = self._build_pystray_icon()
                self._icon.run_detached()
            except Exception:
                self._icon = None

        self._notify_balloon("KidGuard", "Đang hoạt động minh bạch.")
        # Không chặn luồng GUI chính khi gửi nhịp tim đầu tiên; TrayController gửi ngay ở luồng nền
        self.controller.set_tray_visible(True, send_immediately=False)
        self.controller.start()

        if self.open_enroll_on_start:
            self._ui_queue.put(("open_enroll", None))
        if self.open_transparency_on_start:
            self._ui_queue.put(("open_transparency", None))

        self._root.after(200, self._process_ui_queue)
        try:
            self._root.mainloop()
        finally:
            self.shutdown()
        return 0

    def shutdown(self) -> None:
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
        _release_single_instance_mutex(self._instance_mutex)
        self._instance_mutex = None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Khởi chạy OGK-Agent Tray UI.")
    parser.add_argument("--ipc-host", default=None)
    parser.add_argument("--ipc-port", type=int, default=None)
    parser.add_argument("--token-file", type=Path, default=None)
    parser.add_argument("--open-enroll", action="store_true")
    parser.add_argument("--open-transparency", action="store_true")
    parser.add_argument("--show-panel", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(name)s: %(message)s")
    client = IPCClient(host=args.ipc_host, port=args.ipc_port, token_path=args.token_file)
    app = KidGuardTrayApp(
        ipc_client=client,
        open_enroll_on_start=args.open_enroll,
        open_transparency_on_start=args.open_transparency,
        show_panel_on_start=True if args.show_panel else None,
    )
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
