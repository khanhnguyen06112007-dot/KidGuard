"""[D1.1–D1.4] Các hộp thoại minh bạch dành cho trẻ trong OGK-Agent Tray UI.

Bao gồm:
- EnrollmentDialog (D1.1): Ghép đôi thiết bị bằng mã 8 ký tự.
- TimeStatusDialog (D1.2): Đồng hồ thời gian còn lại, khung giờ cho phép hôm nay & ngân sách nhóm app.
- QuotaWarningDialog (D1.2): Cảnh báo các mốc 10 / 5 / 1 phút.
- GracePeriodDialog (D1.2): Đếm ngược ân hạn 60 giây để trẻ kịp lưu bài.
- ExtraTimeRequestDialog & FalsePositiveRequestDialog (D1.3): Nút 'Xin thêm giờ' & 'Báo chặn nhầm' (NT3).
- RequestFeedbackDialog (D1.3): Thông báo phản hồi khi phụ huynh duyệt / từ chối yêu cầu.
- BlockExplanationDialog (D1.4): Pop-up giải thích minh bạch khi chặn ứng dụng / web (NT4).
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

from agent.tray.ipc_client import IPCClient, IPCClientError, format_duration_vi

# Bảng màu thân thiện, dịu mắt cho trẻ em
PALETTE = {
    "bg": "#F4F8FB",
    "card": "#FFFFFF",
    "primary": "#1D6FA5",
    "primary_dark": "#15547E",
    "success": "#1E8E5A",
    "warning": "#D97706",
    "danger": "#C83E3B",
    "text": "#1E293B",
    "muted": "#526277",
    "border": "#DCE5EE",
}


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


def _make_toplevel(master: Any, title: str, width: int, height: int, topmost: bool = True) -> Any:
    tk, _, _ = _import_tk()
    win = tk.Toplevel(master)
    win.title(f"KidGuard — {title}")
    win.configure(bg=PALETTE["bg"])
    win.resizable(False, False)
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


def show_enrollment_dialog(
    master: Any,
    ipc_client: IPCClient,
    *,
    on_enrolled: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """[D1.1] Hộp thoại ghép đôi thiết bị bằng mã 8 ký tự (điểm đồng ý Nghị định 13/2023)."""
    tk, ttk, messagebox = _import_tk()
    win = _make_toplevel(master, "Ghép đôi thiết bị", 470, 355)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(
        frame,
        text="Ghép đôi máy tính với KidGuard",
        font=("Segoe UI", 14, "bold"),
        fg=PALETTE["primary_dark"],
        bg=PALETTE["bg"],
    ).pack(anchor="w")

    tk.Label(
        frame,
        text=(
            "Nhập mã ghép đôi 8 ký tự do phụ huynh tạo trên Dashboard (có hiệu lực 10 phút).\n"
            "KidGuard luôn chạy minh bạch — không ẩn tiến trình và không đọc nội dung cá nhân."
        ),
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
        justify="left",
        wraplength=420,
    ).pack(anchor="w", pady=(6, 14))

    tk.Label(frame, text="Mã ghép đôi (8 ký tự):", font=("Segoe UI", 10, "bold"), bg=PALETTE["bg"], fg=PALETTE["text"]).pack(anchor="w")
    code_var = tk.StringVar()
    code_entry = ttk.Entry(frame, textvariable=code_var, font=("Consolas", 14, "bold"))
    code_entry.pack(fill="x", pady=(4, 12))
    code_entry.focus_set()

    tk.Label(frame, text="Tên thiết bị:", font=("Segoe UI", 10, "bold"), bg=PALETTE["bg"], fg=PALETTE["text"]).pack(anchor="w")
    name_var = tk.StringVar(value=socket.gethostname() or "Windows PC")
    ttk.Entry(frame, textvariable=name_var, font=("Segoe UI", 10)).pack(fill="x", pady=(4, 12))

    status_var = tk.StringVar(value="")
    status_lbl = tk.Label(frame, textvariable=status_var, font=("Segoe UI", 9), fg=PALETTE["danger"], bg=PALETTE["bg"], wraplength=420, justify="left")
    status_lbl.pack(anchor="w", pady=(0, 8))

    def _submit() -> None:
        code = code_var.get().strip().upper()
        dev_name = name_var.get().strip() or "Windows PC"
        if len(code) != 8:
            status_var.set("Mã ghép đôi phải gồm đúng 8 ký tự (chữ in hoa và số).")
            return
        try:
            res = ipc_client.enroll(code, device_name=dev_name)
        except IPCClientError as exc:
            status_var.set(f"Ghép đôi thất bại: {exc}")
            return
        messagebox.showinfo(
            "KidGuard — Ghép đôi thành công",
            f"Thiết bị '{res.get('device_name', dev_name)}' đã kết nối thành công!\n"
            f"Mã thiết bị: {res.get('device_id', '')}",
            parent=win,
        )
        if on_enrolled is not None:
            on_enrolled(res)
        win.destroy()

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", pady=(6, 0))
    ttk.Button(btns, text="Hủy", command=win.destroy).pack(side="right", padx=(8, 0))
    ttk.Button(btns, text="Xác nhận ghép đôi", command=_submit).pack(side="right")
    win.bind("<Return>", lambda _e: _submit())
    return win


def show_time_status_dialog(
    master: Any,
    status: dict[str, Any],
    *,
    on_request_extra_time: Callable[[], None] | None = None,
    on_open_transparency: Callable[[], None] | None = None,
) -> Any:
    """[D1.2] Hiển thị đồng hồ thời gian còn lại, khung giờ cho phép hôm nay & ngân sách nhóm app."""
    tk, ttk, _ = _import_tk()
    win = _make_toplevel(master, "Thời gian sử dụng hôm nay", 480, 430)

    tinfo = status.get("time") or {}
    remaining = float(tinfo.get("remaining_sec") or 0)
    used = float(tinfo.get("used_sec") or 0)
    limit = max(1.0, float(tinfo.get("limit_sec") or 5400))
    bonus = float(tinfo.get("bonus_sec") or 0)
    windows = tinfo.get("today_allowed_windows") or ["07:00 - 21:00"]
    locked = bool(tinfo.get("locked"))
    in_grace = bool(tinfo.get("in_grace_period"))
    app_groups = tinfo.get("app_groups") or {}

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    state_color = PALETTE["danger"] if locked else (PALETTE["warning"] if in_grace else PALETTE["success"])
    state_text = (
        f"Đang tạm khóa: {tinfo.get('lock_reason') or 'Ngoài khung giờ / hết hạn mức'}"
        if locked
        else (
            f"Đang trong thời gian ân hạn ({int(round(float(tinfo.get('grace_remaining_sec') or 0)))}s)"
            if in_grace
            else "Đang trong khung giờ được phép sử dụng"
        )
    )

    card = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=14)
    card.pack(fill="x")

    tk.Label(card, text="Thời gian sử dụng còn lại hôm nay", font=("Segoe UI", 10), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
    tk.Label(card, text=format_duration_vi(remaining), font=("Segoe UI", 24, "bold"), fg=state_color, bg=PALETTE["card"]).pack(anchor="w", pady=(2, 6))

    pct = min(100.0, max(0.0, (used / limit) * 100.0))
    pb = ttk.Progressbar(card, orient="horizontal", mode="determinate", value=pct)
    pb.pack(fill="x", pady=(0, 6))

    bonus_note = f" (gồm +{format_duration_vi(bonus)} phụ huynh thưởng)" if bonus > 0 else ""
    tk.Label(
        card,
        text=f"Đã dùng: {format_duration_vi(used)} / {format_duration_vi(limit)}{bonus_note}",
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["card"],
    ).pack(anchor="w")
    tk.Label(card, text=state_text, font=("Segoe UI", 9, "bold"), fg=state_color, bg=PALETTE["card"], wraplength=400, justify="left").pack(anchor="w", pady=(6, 0))

    sched_frame = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=12)
    sched_frame.pack(fill="x", pady=(12, 0))
    tk.Label(sched_frame, text="Khung giờ cho phép hôm nay (Lịch 7×48):", font=("Segoe UI", 10, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
    windows_txt = ", ".join(windows) if windows else "Hôm nay không có khung giờ mở."
    tk.Label(sched_frame, text=windows_txt, font=("Segoe UI", 10), fg=PALETTE["primary_dark"], bg=PALETTE["card"], wraplength=400, justify="left").pack(anchor="w", pady=(4, 0))

    if app_groups:
        grp_frame = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=16, pady=10)
        grp_frame.pack(fill="x", pady=(10, 0))
        tk.Label(grp_frame, text="Ngân sách theo nhóm ứng dụng:", font=("Segoe UI", 9, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
        for grp_name, info in list(app_groups.items())[:4]:
            g_used = format_duration_vi(info.get("used_sec"))
            g_lim = "Không giới hạn" if info.get("unlimited") else format_duration_vi(info.get("limit_sec"))
            tk.Label(
                grp_frame,
                text=f"• {grp_name}: đã dùng {g_used} / {g_lim}",
                font=("Segoe UI", 9),
                fg=PALETTE["danger"] if info.get("exceeded") else PALETTE["muted"],
                bg=PALETTE["card"],
            ).pack(anchor="w")

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(14, 0))
    if on_request_extra_time is not None:
        ttk.Button(btns, text="Xin thêm giờ", command=lambda: (win.destroy(), on_request_extra_time())).pack(side="left")
    if on_open_transparency is not None:
        ttk.Button(btns, text="Hôm nay em đã dùng gì", command=lambda: (win.destroy(), on_open_transparency())).pack(side="left", padx=(8, 0))
    ttk.Button(btns, text="Đóng", command=win.destroy).pack(side="right")
    return win


def show_quota_warning_dialog(
    master: Any,
    notif: dict[str, Any],
    *,
    on_request_extra_time: Callable[[], None] | None = None,
) -> Any:
    """[D1.2] Hộp thoại cảnh báo thân thiện tại các mốc 10, 5 và 1 phút."""
    tk, ttk, _ = _import_tk()
    mins = notif.get("minutes_remaining")
    title = f"Còn {mins} phút sử dụng" if mins is not None else "Nhắc nhở thời gian"
    win = _make_toplevel(master, title, 430, 230)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text=f"⏰ {title}", font=("Segoe UI", 14, "bold"), fg=PALETTE["warning"], bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(
        frame,
        text=str(notif.get("reason") or "Em hãy lưu lại bài tập đang làm trước khi hết giờ nhé!"),
        font=("Segoe UI", 10),
        fg=PALETTE["text"],
        bg=PALETTE["bg"],
        wraplength=380,
        justify="left",
    ).pack(anchor="w", pady=(10, 8))
    tk.Label(
        frame,
        text=f"Người đặt quy tắc: {notif.get('rule_author') or 'Phụ huynh'}",
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
    ).pack(anchor="w")

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(14, 0))
    if on_request_extra_time is not None:
        ttk.Button(btns, text="Xin thêm giờ", command=lambda: (win.destroy(), on_request_extra_time())).pack(side="left")
    ttk.Button(btns, text="Em đã hiểu", command=win.destroy).pack(side="right")
    return win


def show_grace_period_dialog(
    master: Any,
    grace_seconds: int = 60,
    *,
    rule_author: str = "Phụ huynh",
    on_request_extra_time: Callable[[], None] | None = None,
) -> Any:
    """[D1.2] Hộp thoại đếm ngược khoảng ân hạn 60 giây để trẻ kịp lưu bài (F1, NT6)."""
    tk, ttk, _ = _import_tk()
    win = _make_toplevel(master, "Ân hạn lưu bài (60 giây)", 460, 290)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text="⏳ Đã hết thời gian hôm nay — Hãy lưu bài ngay!", font=("Segoe UI", 13, "bold"), fg=PALETTE["danger"], bg=PALETTE["bg"]).pack(anchor="w")
    remaining = {"sec": max(1, int(grace_seconds))}
    countdown_var = tk.StringVar(value=f"Còn {remaining['sec']} giây trước khi khóa màn hình")
    tk.Label(frame, textvariable=countdown_var, font=("Segoe UI", 16, "bold"), fg=PALETTE["warning"], bg=PALETTE["bg"]).pack(anchor="w", pady=(10, 6))

    pb = ttk.Progressbar(frame, orient="horizontal", mode="determinate", maximum=max(1, int(grace_seconds)), value=remaining["sec"])
    pb.pack(fill="x", pady=(0, 10))

    tk.Label(
        frame,
        text=(
            f"Người đặt quy tắc: {rule_author}\n"
            "Lưu ý an toàn (NT6): Việc khóa màn hình không bao giờ chặn các chức năng "
            "hoặc cuộc gọi khẩn cấp của hệ điều hành."
        ),
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
        wraplength=410,
        justify="left",
    ).pack(anchor="w")

    def _tick() -> None:
        if not win.winfo_exists():
            return
        remaining["sec"] -= 1
        if remaining["sec"] <= 0:
            countdown_var.set("Đang khóa phiên sử dụng...")
            pb["value"] = 0
            return
        countdown_var.set(f"Còn {remaining['sec']} giây trước khi khóa màn hình")
        pb["value"] = remaining["sec"]
        win.after(1000, _tick)

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(12, 0))
    if on_request_extra_time is not None:
        ttk.Button(btns, text="Xin thêm giờ ngay", command=lambda: on_request_extra_time()).pack(side="left")
    ttk.Button(btns, text="Ẩn cửa sổ", command=win.destroy).pack(side="right")
    win.after(1000, _tick)
    return win


def show_extra_time_request_dialog(
    master: Any,
    ipc_client: IPCClient,
    *,
    on_submitted: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """[D1.3] Hộp thoại gửi yêu cầu 'Xin thêm giờ' tới phụ huynh (NT3)."""
    tk, ttk, messagebox = _import_tk()
    win = _make_toplevel(master, "Xin thêm giờ", 450, 340)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text="🙋 Xin thêm thời gian sử dụng", font=("Segoe UI", 13, "bold"), fg=PALETTE["primary_dark"], bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(
        frame,
        text="Yêu cầu sẽ được gửi tới Dashboard của phụ huynh. Em sẽ nhận thông báo ngay khi phụ huynh phản hồi.",
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
        wraplength=400,
        justify="left",
    ).pack(anchor="w", pady=(6, 12))

    tk.Label(frame, text="Số phút muốn xin thêm:", font=("Segoe UI", 10, "bold"), bg=PALETTE["bg"], fg=PALETTE["text"]).pack(anchor="w")
    mins_var = tk.IntVar(value=15)
    opts = tk.Frame(frame, bg=PALETTE["bg"])
    opts.pack(anchor="w", pady=(4, 12))
    for m in (15, 30, 45, 60):
        ttk.Radiobutton(opts, text=f"+{m} phút", value=m, variable=mins_var).pack(side="left", padx=(0, 12))

    tk.Label(frame, text="Lý do (ví dụ: Em cần làm nốt bài tập Toán):", font=("Segoe UI", 10, "bold"), bg=PALETTE["bg"], fg=PALETTE["text"]).pack(anchor="w")
    reason_text = tk.Text(frame, height=4, font=("Segoe UI", 10), wrap="word")
    reason_text.pack(fill="x", pady=(4, 12))

    def _submit() -> None:
        reason = reason_text.get("1.0", "end").strip()
        try:
            res = ipc_client.submit_request(
                "extra_time",
                requested_minutes=int(mins_var.get()),
                reason=reason,
            )
        except IPCClientError as exc:
            messagebox.showerror("KidGuard — Không gửi được yêu cầu", str(exc), parent=win)
            return
        msg = (
            "Đang mất mạng — yêu cầu đã được lưu tạm và sẽ gửi khi có kết nối."
            if res.get("status") == "queued_offline"
            else "Đã gửi yêu cầu xin thêm giờ tới phụ huynh! Hãy chờ phản hồi nhé."
        )
        messagebox.showinfo("KidGuard — Đã gửi yêu cầu", msg, parent=win)
        if on_submitted is not None:
            on_submitted(res)
        win.destroy()

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    ttk.Button(btns, text="Hủy", command=win.destroy).pack(side="right", padx=(8, 0))
    ttk.Button(btns, text="Gửi yêu cầu", command=_submit).pack(side="right")
    return win


def show_false_positive_dialog(
    master: Any,
    ipc_client: IPCClient,
    *,
    initial_subject: str = "",
    on_submitted: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """[D1.3] Hộp thoại gửi yêu cầu 'Con nghĩ trang này bị chặn nhầm' (NT3)."""
    tk, ttk, messagebox = _import_tk()
    win = _make_toplevel(master, "Con nghĩ trang này bị chặn nhầm", 460, 355)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text="📢 Con nghĩ trang/ứng dụng này bị chặn nhầm", font=("Segoe UI", 13, "bold"), fg=PALETTE["primary_dark"], bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(
        frame,
        text="Chỉ nhập tên miền (ví dụ: wikipedia.org) hoặc tên ứng dụng (ví dụ: scratch.exe) — không cần dán đường link dài (NT2).",
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
        wraplength=410,
        justify="left",
    ).pack(anchor="w", pady=(6, 12))

    tk.Label(frame, text="Tên miền hoặc tên ứng dụng:", font=("Segoe UI", 10, "bold"), bg=PALETTE["bg"], fg=PALETTE["text"]).pack(anchor="w")
    subj_var = tk.StringVar(value=initial_subject)
    subj_entry = ttk.Entry(frame, textvariable=subj_var, font=("Segoe UI", 10))
    subj_entry.pack(fill="x", pady=(4, 12))
    subj_entry.focus_set()

    tk.Label(frame, text="Giải thích cho phụ huynh:", font=("Segoe UI", 10, "bold"), bg=PALETTE["bg"], fg=PALETTE["text"]).pack(anchor="w")
    reason_text = tk.Text(frame, height=4, font=("Segoe UI", 10), wrap="word")
    reason_text.pack(fill="x", pady=(4, 12))

    def _submit() -> None:
        subject = subj_var.get().strip()
        reason = reason_text.get("1.0", "end").strip()
        if not subject:
            messagebox.showwarning("KidGuard", "Em hãy nhập tên miền hoặc tên ứng dụng bị chặn nhầm.", parent=win)
            return
        try:
            res = ipc_client.submit_request(
                "false_positive",
                subject=subject,
                reason=reason,
            )
        except IPCClientError as exc:
            messagebox.showerror("KidGuard — Không gửi được yêu cầu", str(exc), parent=win)
            return
        msg = (
            "Đang mất mạng — yêu cầu đã được lưu tạm."
            if res.get("status") == "queued_offline"
            else f"Đã gửi báo chặn nhầm cho '{subject}' tới phụ huynh!"
        )
        messagebox.showinfo("KidGuard — Đã gửi yêu cầu", msg, parent=win)
        if on_submitted is not None:
            on_submitted(res)
        win.destroy()

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom")
    ttk.Button(btns, text="Hủy", command=win.destroy).pack(side="right", padx=(8, 0))
    ttk.Button(btns, text="Gửi tới phụ huynh", command=_submit).pack(side="right")
    return win


def show_block_explanation_dialog(
    master: Any,
    notif: dict[str, Any],
    *,
    on_report_false_positive: Callable[[str], None] | None = None,
) -> Any:
    """[D1.4] Pop-up giải thích minh bạch mỗi khi ứng dụng hoặc trang web bị chặn (NT4)."""
    tk, ttk, _ = _import_tk()
    is_app = str(notif.get("type") or "") == "blocked_app"
    subject = str(notif.get("second_level_domain") or notif.get("domain") or notif.get("subject") or "Nội dung").strip()
    reason = str(notif.get("reason") or "Mục này đang nằm trong danh sách giới hạn.").strip()
    rule_author = str(notif.get("rule_author") or "Phụ huynh").strip() or "Phụ huynh"

    heading = "Ứng dụng tạm thời bị chặn" if is_app else "Trang web tạm thời bị chặn"
    win = _make_toplevel(master, heading, 470, 315)

    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text=f"🛡️ {heading}", font=("Segoe UI", 14, "bold"), fg=PALETTE["danger"], bg=PALETTE["bg"]).pack(anchor="w")

    box = tk.Frame(frame, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=14, pady=12)
    box.pack(fill="x", pady=(12, 12))

    label_kind = "Ứng dụng:" if is_app else "Trang web:"
    tk.Label(box, text=f"{label_kind} {subject}", font=("Segoe UI", 11, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
    tk.Label(box, text=f"Lý do: {reason}", font=("Segoe UI", 10), fg=PALETTE["text"], bg=PALETTE["card"], wraplength=395, justify="left").pack(anchor="w", pady=(6, 6))
    tk.Label(box, text=f"Người đặt quy tắc: {rule_author}", font=("Segoe UI", 9, "bold"), fg=PALETTE["primary_dark"], bg=PALETTE["card"]).pack(anchor="w")

    tk.Label(
        frame,
        text="Nếu em nghĩ đây là trang học tập hoặc bị chặn nhầm, em có thể gửi yêu cầu để phụ huynh xem lại.",
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
        wraplength=420,
        justify="left",
    ).pack(anchor="w")

    btns = tk.Frame(frame, bg=PALETTE["bg"])
    btns.pack(fill="x", side="bottom", pady=(10, 0))
    if on_report_false_positive is not None:
        ttk.Button(
            btns,
            text="Con nghĩ trang này bị chặn nhầm",
            command=lambda: (win.destroy(), on_report_false_positive(subject)),
        ).pack(side="left")
    ttk.Button(btns, text="Đã hiểu", command=win.destroy).pack(side="right")
    return win


def show_request_feedback_dialog(master: Any, req_item: dict[str, Any]) -> Any:
    """[D1.3] Hiển thị thông báo phản hồi khi phụ huynh duyệt hoặc từ chối yêu cầu NT3."""
    tk, ttk, _ = _import_tk()
    approved = str(req_item.get("status") or "") == "approved"
    req_type = str(req_item.get("request_type") or "")
    type_label = "Xin thêm giờ" if req_type == "extra_time" else f"Báo chặn nhầm ({req_item.get('subject') or ''})"
    title = "Phụ huynh đã duyệt yêu cầu!" if approved else "Phụ huynh chưa duyệt yêu cầu"
    color = PALETTE["success"] if approved else PALETTE["warning"]

    win = _make_toplevel(master, title, 440, 250)
    frame = tk.Frame(win, bg=PALETTE["bg"], padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    icon = "✅" if approved else "💬"
    tk.Label(frame, text=f"{icon} {title}", font=("Segoe UI", 13, "bold"), fg=color, bg=PALETTE["bg"]).pack(anchor="w")
    tk.Label(frame, text=f"Yêu cầu: {type_label}", font=("Segoe UI", 10, "bold"), fg=PALETTE["text"], bg=PALETTE["bg"]).pack(anchor="w", pady=(10, 4))

    note = str(req_item.get("parent_note") or "").strip() or (
        "Yêu cầu của em đã được áp dụng." if approved else "Phụ huynh đã xem xét yêu cầu của em."
    )
    tk.Label(
        frame,
        text=f"Phản hồi của phụ huynh: {note}",
        font=("Segoe UI", 10),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
        wraplength=390,
        justify="left",
    ).pack(anchor="w", pady=(4, 12))

    btn_row = tk.Frame(frame, bg=PALETTE["bg"])
    btn_row.pack(fill="x", side="bottom")
    ttk.Button(btn_row, text="Đóng", command=win.destroy).pack(side="right")
    return win
