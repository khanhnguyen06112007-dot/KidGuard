"""[D1.1–D1.5] Ứng dụng Khay hệ thống OGK-Agent — Tray UI (minh bạch NT1, NT3, NT4, NT5, F5).

- Biểu tượng khay hệ thống luôn hiển thị (pystray + Pillow), có thông báo khởi động NT1.
- Duy trì nhịp tim định kỳ (5 giây) gửi về Service qua IPC 127.0.0.1 kèm `tray_visible`,
  `idle_sec` và `session_locked` (phục vụ đếm giờ chính xác dưới Session 0 và chống ẩn F5).
- Nếu không thể hiển thị biểu tượng Tray UI, báo ngay `tray_visible=False` để Service chủ động dừng.
- Tkinter chạy trên main thread, xử lý hàng đợi tác vụ UI an toàn từ các thread nền.
"""

from __future__ import annotations

import argparse
import logging
import queue
import sys
from pathlib import Path
from typing import Any

# Bảo đảm in tiếng Việt UTF-8 trên console Windows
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

from agent.tray.dialogs import (
    show_block_explanation_dialog,
    show_enrollment_dialog,
    show_extra_time_request_dialog,
    show_false_positive_dialog,
    show_grace_period_dialog,
    show_quota_warning_dialog,
    show_request_feedback_dialog,
    show_time_status_dialog,
)
from agent.tray.ipc_client import (
    IPCClient,
    TrayController,
    format_duration_vi,
    format_notification_vi,
)
from agent.tray.transparency_ui import open_transparency_window

logger = logging.getLogger("ogk_agent.tray")

STATE_COLORS: dict[str, str] = {
    "active": "#1E8E5A",    # Xanh lá: đang hoạt động minh bạch
    "warning": "#D97706",   # Vàng cam: cảnh báo / ân hạn 60s
    "locked": "#C83E3B",    # Đỏ: đang tạm khóa
    "offline": "#64748B",   # Xám: mất kết nối IPC hoặc chưa ghép đôi
}


def create_tray_icon_image(state: str = "active", size: int = 64) -> Any:
    """Vẽ biểu tượng khiên KidGuard bằng Pillow (không phụ thuộc file ảnh ngoài)."""
    from PIL import Image, ImageDraw

    color = STATE_COLORS.get(state, STATE_COLORS["active"])
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Hình khiên thân thiện
    shield = [
        (size * 0.50, size * 0.06),
        (size * 0.88, size * 0.20),
        (size * 0.84, size * 0.58),
        (size * 0.50, size * 0.94),
        (size * 0.16, size * 0.58),
        (size * 0.12, size * 0.20),
    ]
    draw.polygon(shield, fill=color, outline="#FFFFFF")

    # Dấu tích trắng ở giữa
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
    """Tính trạng thái màu icon và tooltip hiển thị trên khay hệ thống."""
    if not status:
        return "offline", "KidGuard — Đang chờ kết nối OGK-Agent Service"
    if not status.get("paired"):
        return "offline", "KidGuard — Chưa ghép đôi thiết bị (bấm để nhập mã 8 ký tự)"

    tinfo = status.get("time") or {}
    if tinfo.get("locked"):
        return "locked", f"KidGuard — Tạm khóa ({tinfo.get('lock_reason') or 'hết giờ'})"
    if tinfo.get("in_grace_period"):
        sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
        return "warning", f"KidGuard — Ân hạn {sec} giây để lưu bài!"

    rem = float(tinfo.get("remaining_sec") or 0)
    if rem <= 600:
        return "warning", f"KidGuard — Còn {format_duration_vi(rem)}"
    return "active", f"KidGuard — Còn {format_duration_vi(rem)} (Minh bạch NT1)"


class KidGuardTrayApp:
    """Ứng dụng khay hệ thống chạy trong phiên người dùng Windows."""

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
        # Trên Linux (đặc biệt Ubuntu GNOME Wayland) không có khay X11 chuẩn -> luôn hiện cửa sổ điều khiển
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

    def _remaining_menu_label(self, _item: Any = None) -> str:
        st = self._latest_status
        if not st:
            return "⏳ Đang kết nối dịch vụ OGK-Agent..."
        if not st.get("paired"):
            return "🔗 Chưa ghép đôi thiết bị"
        tinfo = st.get("time") or {}
        if tinfo.get("locked"):
            return "🔒 Phiên đang tạm khóa"
        if tinfo.get("in_grace_period"):
            sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
            return f"⏳ Ân hạn lưu bài: còn {sec} giây"
        return f"🕒 Còn lại hôm nay: {format_duration_vi(tinfo.get('remaining_sec'))}"

    def _notify_balloon(self, title: str, message: str) -> None:
        if self._icon is None:
            return
        try:
            self._icon.notify(message, title)
        except Exception as exc:
            logger.debug("Không gửi được thông báo khay: %s", exc)

    def _build_pystray_icon(self) -> Any:
        import pystray

        menu = pystray.Menu(
            pystray.MenuItem(self._remaining_menu_label, lambda _i, _m: self._ui_queue.put(("open_time", None)), default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("📊 Hôm nay em đã dùng gì (NT5)", lambda _i, _m: self._ui_queue.put(("open_transparency", None))),
            pystray.MenuItem("🙋 Xin thêm giờ (NT3)", lambda _i, _m: self._ui_queue.put(("open_extra_time", None))),
            pystray.MenuItem("📢 Con nghĩ trang này bị chặn nhầm (NT3)", lambda _i, _m: self._ui_queue.put(("open_false_positive", ""))),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("🔗 Ghép đôi thiết bị (mã 8 ký tự)", lambda _i, _m: self._ui_queue.put(("open_enroll", None))),
            pystray.MenuItem("Thoát Tray UI (Dịch vụ sẽ tự dừng — F5)", lambda _i, _m: self._ui_queue.put(("quit", None))),
        )
        return pystray.Icon(
            "KidGuard",
            create_tray_icon_image("active"),
            "KidGuard (OpenGuard Kids) — Minh bạch NT1",
            menu,
        )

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
                ok, msg = payload
                if not ok and self._panel_detail_var is not None:
                    self._panel_detail_var.set(f"Chưa kết nối được Agent IPC: {msg}")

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

        self._notify_balloon(fmt["title"], fmt["reason"])

    def _update_panel_labels(self) -> None:
        if self._panel_status_var is None or self._panel_detail_var is None:
            return
        st = self._latest_status
        if not st:
            self._panel_status_var.set("⏳ Đang kết nối OGK-Agent Service...")
            self._panel_detail_var.set("Hãy đảm bảo Cửa sổ 2 (OGK-Agent) đang chạy.")
            return
        if not st.get("paired"):
            self._panel_status_var.set("🔗 Thiết bị chưa ghép đôi")
            self._panel_detail_var.set("Bấm nút 'Ghép đôi thiết bị (mã 8 ký tự)' bên dưới để nhập mã từ Dashboard.")
            return
        tinfo = st.get("time") or {}
        windows = ", ".join(tinfo.get("today_allowed_windows") or ["07:00 - 21:00"])
        if tinfo.get("locked"):
            self._panel_status_var.set("🔒 Phiên sử dụng đang tạm khóa")
            self._panel_detail_var.set(str(tinfo.get("lock_reason") or "Ngoài khung giờ hoặc hết hạn mức."))
        elif tinfo.get("in_grace_period"):
            sec = int(round(float(tinfo.get("grace_remaining_sec") or 0)))
            self._panel_status_var.set(f"⏳ Ân hạn lưu bài: còn {sec} giây")
            self._panel_detail_var.set("Hãy lưu lại bài học ngay hoặc bấm 'Xin thêm giờ'.")
        else:
            rem = format_duration_vi(tinfo.get("remaining_sec"))
            self._panel_status_var.set(f"🛡️ Còn lại hôm nay: {rem}")
            self._panel_detail_var.set(f"Khung giờ hôm nay: {windows} · Chế độ minh bạch NT1")

    def _build_control_panel(self) -> None:
        """Tạo cửa sổ bảng điều khiển KidGuard (hiện trực tiếp trên Linux / khi cần mở nhanh)."""
        import tkinter as tk
        from tkinter import ttk
        from agent.tray.dialogs import PALETTE, _center_window

        root = self._root
        root.title("KidGuard — Bảng điều khiển của Trẻ (NT1/NT3/NT5)")
        root.configure(bg=PALETTE["bg"])
        root.resizable(False, False)
        _center_window(root, 430, 405)
        root.protocol("WM_DELETE_WINDOW", lambda: self._ui_queue.put(("quit", None)))

        header = tk.Frame(root, bg=PALETTE["primary_dark"], padx=18, pady=12)
        header.pack(fill="x")
        tk.Label(
            header,
            text="🛡️ KidGuard (OpenGuard Kids)",
            font=("Segoe UI", 13, "bold"),
            fg="#FFFFFF",
            bg=PALETTE["primary_dark"],
        ).pack(anchor="w")
        tk.Label(
            header,
            text="Công cụ đồng hành minh bạch — luôn hiển thị (NT1)",
            font=("Segoe UI", 9),
            fg="#D6ECFA",
            bg=PALETTE["primary_dark"],
        ).pack(anchor="w")

        body = tk.Frame(root, bg=PALETTE["bg"], padx=18, pady=14)
        body.pack(fill="both", expand=True)

        self._panel_status_var = tk.StringVar(value="⏳ Đang kết nối OGK-Agent Service...")
        self._panel_detail_var = tk.StringVar(value="Đang gửi nhịp tim minh bạch (F5) tới Service...")

        status_card = tk.Frame(
            body,
            bg=PALETTE["card"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        status_card.pack(fill="x", pady=(0, 12))
        tk.Label(
            status_card,
            textvariable=self._panel_status_var,
            font=("Segoe UI", 11, "bold"),
            fg=PALETTE["primary_dark"],
            bg=PALETTE["card"],
        ).pack(anchor="w")
        tk.Label(
            status_card,
            textvariable=self._panel_detail_var,
            font=("Segoe UI", 9),
            fg=PALETTE["muted"],
            bg=PALETTE["card"],
            wraplength=365,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        buttons = [
            ("🔗 Ghép đôi thiết bị (Nhập mã 8 ký tự)", "open_enroll", None),
            ("🕒 Xem thời gian còn lại & Khung giờ hôm nay", "open_time", None),
            ("📊 Hôm nay em đã dùng gì & Nhật ký luật (NT5)", "open_transparency", None),
            ("🙋 Xin thêm giờ (NT3)", "open_extra_time", None),
            ("📢 Con nghĩ trang này bị chặn nhầm (NT3)", "open_false_positive", ""),
        ]
        for text_lbl, act, arg in buttons:
            ttk.Button(
                body,
                text=text_lbl,
                command=lambda a=act, p=arg: self._ui_queue.put((a, p)),
            ).pack(fill="x", pady=3)

        ttk.Button(
            body,
            text="Thoát Tray UI (Service tự dừng — F5)",
            command=lambda: self._ui_queue.put(("quit", None)),
        ).pack(fill="x", pady=(10, 0))

        root.deiconify()
        root.lift()

    def run(self) -> int:
        """Khởi chạy Tray UI: đảm bảo biểu tượng luôn hiển thị (NT1) và nhịp tim F5."""
        import tkinter as tk

        self._root = tk.Tk()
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
                # Báo ngay cho Service để tự dừng (chống chế độ ẩn F5)
                self.controller.set_tray_visible(False, send_immediately=True)
                self._root.destroy()
                return 1
        else:
            # Trên Linux (GNOME Wayland thường ẩn khay X11), thử bật pystray nếu có và vẫn giữ bảng điều khiển hiển thị
            try:
                self._icon = self._build_pystray_icon()
                self._icon.run_detached()
            except Exception as exc:
                logger.info("Bỏ qua pystray trên Linux (%s); dùng cửa sổ bảng điều khiển KidGuard (NT1).", exc)
                self._icon = None

        # Thông báo khởi động minh bạch (NT1)
        self._notify_balloon(
            "KidGuard đã sẵn sàng đồng hành (NT1)",
            "Bấm vào biểu tượng khiên ở khay hệ thống để xem thời gian còn lại hoặc gửi yêu cầu tới phụ huynh.",
        )

        self.controller.set_tray_visible(True, send_immediately=True)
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
        # Báo tray_visible=False khi thoát để Service tuân thủ F5
        self.controller.set_tray_visible(False, send_immediately=True)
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Khởi chạy OGK-Agent Tray UI (minh bạch NT1, NT3, NT4, NT5)."
    )
    parser.add_argument("--ipc-host", default=None, help="Địa chỉ IPC Service (mặc định 127.0.0.1)")
    parser.add_argument("--ipc-port", type=int, default=None, help="Cổng IPC Service (mặc định 18765)")
    parser.add_argument("--token-file", type=Path, default=None, help="Đường dẫn tệp ipc_token.txt")
    parser.add_argument("--open-enroll", action="store_true", help="Mở ngay hộp thoại nhập mã ghép 8 ký tự")
    parser.add_argument("--open-transparency", action="store_true", help="Mở ngay màn hình 'Hôm nay em đã dùng gì'")
    parser.add_argument("--show-panel", action="store_true", help="Luôn mở cửa sổ bảng điều khiển KidGuard")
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
