"""[D1.1–D1.4] Hộp thoại tối giản (Sáng / Tối) dành cho trẻ trong OGK-Agent Tray UI."""

from __future__ import annotations

import socket
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent.tray.ipc_client import IPCClient, IPCClientError, format_duration_vi

THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0F172A",
        "card": "#1E293B",
        "tile": "#263449",
        "primary": "#38BDF8",
        "primary_dark": "#0EA5E9",
        "success": "#34D399",
        "warning": "#FBBF24",
        "danger": "#F87171",
        "text": "#F1F5F9",
        "muted": "#94A3B8",
        "border": "#334155",
        "input_bg": "#0B1220",
    },
    "light": {
        "bg": "#EDF3FA",
        "card": "#FFFFFF",
        "tile": "#F5F9FF",
        "primary": "#0284C7",
        "primary_dark": "#0369A1",
        "success": "#059669",
        "warning": "#D97706",
        "danger": "#DC2626",
        "text": "#0F172A",
        "muted": "#475569",
        "border": "#CBD5E1",
        "input_bg": "#FFFFFF",
    },
}

_CURRENT_THEME = "dark"
PALETTE: dict[str, str] = dict(THEMES[_CURRENT_THEME])


def get_theme_name() -> str:
    return _CURRENT_THEME


def set_theme_name(name: str) -> dict[str, str]:
    global _CURRENT_THEME
    _CURRENT_THEME = "light" if name == "light" else "dark"
    PALETTE.clear()
    PALETTE.update(THEMES[_CURRENT_THEME])
    return dict(PALETTE)


def toggle_theme_name() -> str:
    set_theme_name("light" if _CURRENT_THEME == "dark" else "dark")
    return _CURRENT_THEME


def _import_tk():
    import tkinter as tk
    from tkinter import messagebox, ttk

    return tk, ttk, messagebox


def _center_window(win: Any, width: int, height: int) -> None:
    win.update_idletasks()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    x = max(20, (sw - width) // 2)
    y = max(20, (sh - height) // 2)
    win.geometry(f"{width}x{height}+{x}+{y}")


_ICON_PATH = Path(__file__).resolve().parents[2] / "assets" / "kidguard.ico"


def set_windows_app_id(app_id: str = "OpenGuardKids.KidGuard.TrayUI") -> None:
    """Đặt AppUserModelID để Windows Taskbar hiển thị icon KidGuard thay vì icon Python."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def apply_window_icon(win: Any, *, as_default: bool = False) -> bool:
    """Gắn icon assets/kidguard.ico lên thanh tiêu đề và Taskbar của cửa sổ Tkinter."""
    if not _ICON_PATH.is_file():
        return False
    try:
        if as_default:
            win.iconbitmap(default=str(_ICON_PATH))
        else:
            win.iconbitmap(str(_ICON_PATH))
        return True
    except Exception:
        return False


def _make_toplevel(master: Any, title: str, width: int, height: int, topmost: bool = True) -> Any:
    tk, _, _ = _import_tk()
    win = tk.Toplevel(master)
    win.title(f"KidGuard · {title}")
    apply_window_icon(win)
    win.configure(bg=PALETTE["bg"])
    win.resizable(False, False)
    try:
        win.attributes("-alpha", 0.96)
    except Exception:
        pass
    if topmost:
        try:
            win.attributes("-topmost", True)
        except Exception:
            pass
    _center_window(win, width, height)
    win.lift()
    try:
        win.focus_force()
    except Exception:
        pass
    return win


def _styled_button(parent: Any, text: str, command: Any, *, tone: str = "card") -> Any:
    tk, _, _ = _import_tk()
    if tone == "primary":
        bg, fg = PALETTE["primary_dark"], "#FFFFFF"
    elif tone == "danger":
        bg, fg = PALETTE["danger"], "#FFFFFF"
    elif tone == "success":
        bg, fg = PALETTE["success"], "#0F172A"
    else:
        bg, fg = PALETTE["tile"], PALETTE["text"]
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=PALETTE["primary"],
        activeforeground="#FFFFFF",
        relief="flat",
        bd=0,
        padx=14,
        pady=7,
        font=("Segoe UI", 9, "bold"),
        cursor="hand2",
    )


def show_enrollment_dialog(
    master: Any,
    ipc_client: IPCClient,
    *,
    on_enrolled: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """[D1.1] Hộp thoại ghép đôi thiết bị bằng mã 8 ký tự."""
    tk, _, messagebox = _import_tk()
    win = _make_toplevel(master, "Ghép đôi", 400, 290)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text="Ghép đôi thiết bị", font=("Segoe UI", 14, "bold"), fg=PALETTE["text"], bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(frame, text="Nhập mã 8 ký tự từ Dashboard phụ huynh", font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w", pady=(2, 14))

    tk.Label(frame, text="Mã ghép đôi", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")
    code_var = tk.StringVar()
    code_entry = tk.Entry(
        frame,
        textvariable=code_var,
        font=("Consolas", 15, "bold"),
        bg=PALETTE["input_bg"],
        fg=PALETTE["primary"],
        insertbackground=PALETTE["text"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
        highlightcolor=PALETTE["primary"],
    )
    code_entry.pack(fill="x", ipady=6, pady=(4, 10))
    code_entry.focus_set()

    tk.Label(frame, text="Tên máy", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")
    name_var = tk.StringVar(value=socket.gethostname() or "Windows PC")
    tk.Entry(
        frame,
        textvariable=name_var,
        font=("Segoe UI", 10),
        bg=PALETTE["input_bg"],
        fg=PALETTE["text"],
        insertbackground=PALETTE["text"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
    ).pack(fill="x", ipady=5, pady=(4, 8))

    status_var = tk.StringVar(value="")
    tk.Label(frame, textvariable=status_var, font=("Segoe UI", 9), fg=PALETTE["danger"], bg=PALETTE["bg"], wraplength=350, justify="left").pack(anchor="w")

    def _submit() -> None:
        code = code_var.get().strip().upper()
        dev_name = name_var.get().strip() or "Windows PC"
        if len(code) != 8:
            status_var.set("Mã phải đủ 8 ký tự.")
            return
        try:
            res = ipc_client.enroll(code, device_name=dev_name)
        except IPCClientError as exc:
            status_var.set(str(exc))
            return
        messagebox.showinfo("KidGuard", f"Đã ghép đôi: {res.get('device_name', dev_name)}", parent=win)
        if on_enrolled is not None:
            on_enrolled(res)
        win.destroy()

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(8, 0))
    _styled_button(btns, "Hủy", win.destroy).pack(side="right", padx=(8, 0))
    _styled_button(btns, "Kết nối", _submit, tone="primary").pack(side="right")
    win.bind("<Return>", lambda _e: _submit())
    return win


def show_time_status_dialog(
    master: Any,
    status: dict[str, Any],
    *,
    on_request_extra_time: Callable[[], None] | None = None,
    on_open_transparency: Callable[[], None] | None = None,
) -> Any:
    """[D1.2] Đồng hồ thời gian còn lại & khung giờ hôm nay."""
    tk, ttk, _ = _import_tk()
    win = _make_toplevel(master, "Thời gian", 420, 360)

    tinfo = status.get("time") or {}
    remaining = float(tinfo.get("remaining_sec") or 0)
    used = float(tinfo.get("used_sec") or 0)
    limit = max(1.0, float(tinfo.get("limit_sec") or 5400))
    windows = tinfo.get("today_allowed_windows") or ["07:00 - 21:00"]
    locked = bool(tinfo.get("locked"))
    in_grace = bool(tinfo.get("in_grace_period"))
    app_groups = tinfo.get("app_groups") or {}

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)

    color = PALETTE["danger"] if locked else (PALETTE["warning"] if in_grace else PALETTE["success"])

    card = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=14)
    card.pack(fill="x")
    tk.Label(card, text="Còn lại hôm nay", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
    tk.Label(card, text=format_duration_vi(remaining), font=("Segoe UI", 24, "bold"), fg=color, bg=PALETTE["card"]).pack(anchor="w", pady=(2, 6))

    pct = min(100.0, max(0.0, (used / limit) * 100.0))
    ttk.Progressbar(card, orient="horizontal", mode="determinate", value=pct).pack(fill="x", pady=(0, 6))
    tk.Label(card, text=f"{format_duration_vi(used)} / {format_duration_vi(limit)}", font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")

    sched = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=10)
    sched.pack(fill="x", pady=(10, 0))
    tk.Label(sched, text="Khung giờ hôm nay", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
    tk.Label(sched, text=", ".join(windows) if windows else "Đang khóa", font=("Segoe UI", 10, "bold"), fg=PALETTE["primary"], bg=PALETTE["card"]).pack(anchor="w", pady=(3, 0))

    if app_groups:
        gbox = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=8)
        gbox.pack(fill="x", pady=(10, 0))
        for gname, info in list(app_groups.items())[:3]:
            glim = "∞" if info.get("unlimited") else format_duration_vi(info.get("limit_sec"))
            tk.Label(gbox, text=f"{gname}: {format_duration_vi(info.get('used_sec'))} / {glim}", font=("Segoe UI", 9), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(12, 0))
    if on_request_extra_time is not None:
        _styled_button(btns, "Xin thêm giờ", lambda: (win.destroy(), on_request_extra_time()), tone="primary").pack(side="left")
    if on_open_transparency is not None:
        _styled_button(btns, "Hôm nay", lambda: (win.destroy(), on_open_transparency())).pack(side="left", padx=(8, 0))
    _styled_button(btns, "Đóng", win.destroy).pack(side="right")
    return win


def show_quota_warning_dialog(
    master: Any,
    notif: dict[str, Any],
    *,
    on_request_extra_time: Callable[[], None] | None = None,
) -> Any:
    """[D1.2] Cảnh báo các mốc 10 / 5 / 1 phút."""
    tk, _, _ = _import_tk()
    mins = notif.get("minutes_remaining")
    title = f"Còn {mins} phút" if mins is not None else "Sắp hết giờ"
    win = _make_toplevel(master, title, 370, 190)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)
    tk.Label(frame, text=f"⏰ {title}", font=("Segoe UI", 15, "bold"), fg=PALETTE["warning"], bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(frame, text="Hãy lưu bài học trước khi hết giờ.", font=("Segoe UI", 10), fg=PALETTE["text"], bg=PALETTE["bg"]).pack(anchor="w", pady=(8, 4))
    tk.Label(frame, text=f"Luật: {notif.get('rule_author') or 'Phụ huynh'}", font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(10, 0))
    if on_request_extra_time is not None:
        _styled_button(btns, "Xin thêm giờ", lambda: (win.destroy(), on_request_extra_time()), tone="primary").pack(side="left")
    _styled_button(btns, "Đóng", win.destroy).pack(side="right")
    return win


def show_grace_period_dialog(
    master: Any,
    grace_seconds: int = 60,
    *,
    rule_author: str = "Phụ huynh",
    on_request_extra_time: Callable[[], None] | None = None,
) -> Any:
    """[D1.2] Đếm ngược ân hạn 60 giây."""
    tk, ttk, _ = _import_tk()
    win = _make_toplevel(master, "Ân hạn 60 giây", 400, 230)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)
    tk.Label(frame, text="⏳ Lưu bài ngay", font=("Segoe UI", 14, "bold"), fg=PALETTE["danger"], bg=PALETTE["bg"]).pack(anchor="w")
    remaining = {"sec": max(1, int(grace_seconds))}
    cd_var = tk.StringVar(value=f"Khóa sau {remaining['sec']}s")
    tk.Label(frame, textvariable=cd_var, font=("Segoe UI", 18, "bold"), fg=PALETTE["warning"], bg=PALETTE["bg"]).pack(anchor="w", pady=(6, 6))
    pb = ttk.Progressbar(frame, orient="horizontal", mode="determinate", maximum=max(1, int(grace_seconds)), value=remaining["sec"])
    pb.pack(fill="x", pady=(0, 8))
    tk.Label(frame, text=f"Người đặt luật: {rule_author}", font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")

    def _tick() -> None:
        if not win.winfo_exists():
            return
        remaining["sec"] -= 1
        if remaining["sec"] <= 0:
            cd_var.set("Đang khóa...")
            pb["value"] = 0
            return
        cd_var.set(f"Khóa sau {remaining['sec']}s")
        pb["value"] = remaining["sec"]
        win.after(1000, _tick)

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(10, 0))
    if on_request_extra_time is not None:
        _styled_button(btns, "Xin thêm giờ", on_request_extra_time, tone="primary").pack(side="left")
    _styled_button(btns, "Ẩn", win.destroy).pack(side="right")
    win.after(1000, _tick)
    return win


def show_extra_time_request_dialog(
    master: Any,
    ipc_client: IPCClient,
    *,
    on_submitted: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """[D1.3] Hộp thoại 'Xin thêm giờ'."""
    tk, _, messagebox = _import_tk()
    win = _make_toplevel(master, "Xin thêm giờ", 400, 290)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)
    tk.Label(frame, text="Xin thêm giờ", font=("Segoe UI", 14, "bold"), fg=PALETTE["text"], bg=PALETTE["bg"]).pack(anchor="w", pady=(0, 10))

    mins_var = tk.IntVar(value=15)
    opts = tk.Frame(frame, bg=PALETTE["bg"])
    opts.pack(anchor="w", pady=(0, 10))
    for m in (15, 30, 45, 60):
        tk.Radiobutton(
            opts,
            text=f"+{m}p",
            value=m,
            variable=mins_var,
            bg=PALETTE["bg"],
            fg=PALETTE["text"],
            selectcolor=PALETTE["card"],
            activebackground=PALETTE["bg"],
            activeforeground=PALETTE["primary"],
            font=("Segoe UI", 10, "bold"),
        ).pack(side="left", padx=(0, 10))

    tk.Label(frame, text="Lý do", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")
    reason_text = tk.Text(
        frame,
        height=4,
        font=("Segoe UI", 10),
        bg=PALETTE["input_bg"],
        fg=PALETTE["text"],
        insertbackground=PALETTE["text"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
        wrap="word",
    )
    reason_text.pack(fill="x", pady=(4, 12))

    def _submit() -> None:
        try:
            res = ipc_client.submit_request(
                "extra_time",
                requested_minutes=int(mins_var.get()),
                reason=reason_text.get("1.0", "end").strip(),
            )
        except IPCClientError as exc:
            messagebox.showerror("KidGuard", str(exc), parent=win)
            return
        messagebox.showinfo("KidGuard", "Đã gửi yêu cầu.", parent=win)
        if on_submitted is not None:
            on_submitted(res)
        win.destroy()

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    _styled_button(btns, "Hủy", win.destroy).pack(side="right", padx=(8, 0))
    _styled_button(btns, "Gửi", _submit, tone="primary").pack(side="right")
    return win


def show_false_positive_dialog(
    master: Any,
    ipc_client: IPCClient,
    *,
    initial_subject: str = "",
    on_submitted: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """[D1.3] Hộp thoại 'Con nghĩ trang này bị chặn nhầm'."""
    tk, _, messagebox = _import_tk()
    win = _make_toplevel(master, "Báo chặn nhầm", 410, 300)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)
    tk.Label(frame, text="Con nghĩ trang này bị chặn nhầm", font=("Segoe UI", 13, "bold"), fg=PALETTE["text"], bg=PALETTE["bg"]).pack(anchor="w", pady=(0, 10))

    tk.Label(frame, text="Tên miền / Ứng dụng", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")
    subj_var = tk.StringVar(value=initial_subject)
    subj_entry = tk.Entry(
        frame,
        textvariable=subj_var,
        font=("Segoe UI", 10),
        bg=PALETTE["input_bg"],
        fg=PALETTE["text"],
        insertbackground=PALETTE["text"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
    )
    subj_entry.pack(fill="x", ipady=5, pady=(4, 10))
    subj_entry.focus_set()

    tk.Label(frame, text="Lý do", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(anchor="w")
    reason_text = tk.Text(
        frame,
        height=3,
        font=("Segoe UI", 10),
        bg=PALETTE["input_bg"],
        fg=PALETTE["text"],
        insertbackground=PALETTE["text"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
        wrap="word",
    )
    reason_text.pack(fill="x", pady=(4, 10))

    def _submit() -> None:
        subject = subj_var.get().strip()
        if not subject:
            messagebox.showwarning("KidGuard", "Nhập tên miền hoặc ứng dụng.", parent=win)
            return
        try:
            res = ipc_client.submit_request(
                "false_positive",
                subject=subject,
                reason=reason_text.get("1.0", "end").strip(),
            )
        except IPCClientError as exc:
            messagebox.showerror("KidGuard", str(exc), parent=win)
            return
        messagebox.showinfo("KidGuard", "Đã gửi yêu cầu.", parent=win)
        if on_submitted is not None:
            on_submitted(res)
        win.destroy()

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    _styled_button(btns, "Hủy", win.destroy).pack(side="right", padx=(8, 0))
    _styled_button(btns, "Gửi", _submit, tone="primary").pack(side="right")
    return win


_OPEN_BLOCK_DIALOGS: dict[tuple[bool, str], Any] = {}


def show_block_explanation_dialog(
    master: Any,
    notif: dict[str, Any],
    *,
    on_report_false_positive: Callable[[str], None] | None = None,
) -> Any:
    """[D1.4] Pop-up giải thích khi ứng dụng hoặc trang web bị chặn (gộp trùng theo mục)."""
    tk, _, _ = _import_tk()
    is_app = str(notif.get("type") or "") == "blocked_app"
    subject = str(notif.get("second_level_domain") or notif.get("domain") or notif.get("subject") or "").strip()
    reason = str(notif.get("reason") or "Đang bị chặn theo chính sách.").strip()
    rule_author = str(notif.get("rule_author") or "Phụ huynh").strip() or "Phụ huynh"

    key = (is_app, subject.lower())
    existing = _OPEN_BLOCK_DIALOGS.get(key)
    if existing is not None:
        try:
            if existing.winfo_exists():
                existing.lift()
                return existing
        except Exception:
            pass
        _OPEN_BLOCK_DIALOGS.pop(key, None)

    win = _make_toplevel(master, "Đã chặn", 420, 265)
    _OPEN_BLOCK_DIALOGS[key] = win

    def _close() -> None:
        _OPEN_BLOCK_DIALOGS.pop(key, None)
        try:
            win.destroy()
        except Exception:
            pass

    win.protocol("WM_DELETE_WINDOW", _close)
    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)

    heading = "Ứng dụng bị chặn" if is_app else "Trang web bị chặn"
    tk.Label(frame, text=f"🛡️ {heading}", font=("Segoe UI", 14, "bold"), fg=PALETTE["danger"], bg=PALETTE["bg"]).pack(anchor="w")

    box = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=14, pady=12)
    box.pack(fill="x", pady=(10, 12))
    tk.Label(box, text=subject, font=("Segoe UI", 12, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
    tk.Label(box, text=reason, font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["card"], wraplength=355, justify="left").pack(anchor="w", pady=(4, 6))
    tk.Label(box, text=f"Người đặt luật: {rule_author}", font=("Segoe UI", 9, "bold"), fg=PALETTE["primary"], bg=PALETTE["card"]).pack(anchor="w")

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    if on_report_false_positive is not None:
        _styled_button(
            btns,
            "Con nghĩ trang này bị chặn nhầm",
            lambda: (_close(), on_report_false_positive(subject)),
            tone="primary",
        ).pack(side="left")
    _styled_button(btns, "Đóng", _close).pack(side="right")
    return win


def show_request_feedback_dialog(master: Any, req_item: dict[str, Any]) -> Any:
    """[D1.3] Thông báo phản hồi từ phụ huynh."""
    tk, _, _ = _import_tk()
    approved = str(req_item.get("status") or "") == "approved"
    req_type = str(req_item.get("request_type") or "")
    label = f"+{req_item.get('requested_minutes') or 15} phút" if req_type == "extra_time" else str(req_item.get("subject") or "")
    title = "Đã duyệt" if approved else "Đã từ chối"
    color = PALETTE["success"] if approved else PALETTE["warning"]

    win = _make_toplevel(master, title, 380, 200)
    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text=f"{'✅' if approved else '✕'} {title} · {label}", font=("Segoe UI", 13, "bold"), fg=color, bg=PALETTE["bg"]).pack(anchor="w")
    note = str(req_item.get("parent_note") or "").strip() or "Phụ huynh đã phản hồi."
    tk.Label(frame, text=note, font=("Segoe UI", 10), fg=PALETTE["text"], bg=PALETTE["bg"], wraplength=330, justify="left").pack(anchor="w", pady=(10, 12))

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    _styled_button(btns, "Đóng", win.destroy).pack(side="right")
    return win


def show_parent_command_dialog(master: Any, notif: dict[str, Any]) -> Any:
    """Thông báo nổi khi phụ huynh gửi lệnh cộng giờ hoặc mở khóa từ Dashboard."""
    tk, _, _ = _import_tk()
    cmd = str(notif.get("command_type") or notif.get("subject") or "").strip()
    if cmd == "add_15m":
        minutes = int(notif.get("minutes") or 15)
        title = f"Đã cộng +{minutes} phút"
        color = PALETTE["success"]
        icon = "⏱️"
    elif cmd == "unlock":
        title = "Đã mở khóa"
        color = PALETTE["success"]
        icon = "🔓"
    else:
        title = "Thông báo từ phụ huynh"
        color = PALETTE["primary"]
        icon = "🛡️"

    reason = str(notif.get("reason") or "Phụ huynh vừa cập nhật thời gian sử dụng.").strip()
    win = _make_toplevel(master, title, 380, 195)
    frame = tk.Frame(win, bg=PALETTE["bg"], padx=20, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text=f"{icon} {title}", font=("Segoe UI", 13, "bold"), fg=color, bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(frame, text=reason, font=("Segoe UI", 10), fg=PALETTE["text"], bg=PALETTE["bg"], wraplength=330, justify="left").pack(anchor="w", pady=(10, 12))

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    _styled_button(btns, "Đóng", win.destroy).pack(side="right")
    return win
