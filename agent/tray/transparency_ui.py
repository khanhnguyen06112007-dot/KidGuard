"""[D1.5] Màn hình 'Hôm nay em đã dùng gì' & Nhật ký thay đổi luật (Sáng / Tối, tối giản)."""

from __future__ import annotations

from typing import Any

from agent.tray.dialogs import (
    PALETTE,
    _center_window,
    _import_tk,
    _styled_button,
    apply_window_icon,
)
from agent.tray.ipc_client import (
    IPCClient,
    IPCClientError,
    format_audit_entry_vi,
    format_duration_vi,
)


def summarize_report_for_child(report: dict[str, Any]) -> dict[str, Any]:
    """Chuẩn hóa dữ liệu báo cáo cho trẻ (online & offline fallback)."""
    today_sec = int(report.get("today_usage_sec") or 0)
    week_sec = int(report.get("week_usage_sec") or 0)
    blocked = report.get("blocked_summary") or {}
    return {
        "child_name": str(report.get("child_name") or "Em"),
        "offline_fallback": bool(report.get("offline_fallback")),
        "today_text": format_duration_vi(today_sec),
        "week_text": format_duration_vi(week_sec),
        "total_blocked": int(blocked.get("total_blocked") or 0),
        "blocked_apps": int(blocked.get("blocked_apps") or 0),
        "blocked_domains": int(blocked.get("blocked_domains") or 0),
        "pending_requests": int(report.get("pending_requests_count") or 0),
        "daily_usage": list(report.get("daily_usage") or []),
        "top_apps": list(report.get("top_apps") or []),
        "top_domains": list(report.get("top_domains") or []),
        "recent_requests": list(report.get("recent_requests") or []),
    }


def open_transparency_window(master: Any, ipc_client: IPCClient, days: int = 7) -> Any:
    """Mở cửa sổ đa tab 'Hôm nay em đã dùng gì' + 'Nhật ký thay đổi luật'."""
    tk, ttk, _ = _import_tk()
    win = tk.Toplevel(master)
    win.title("KidGuard · Hôm nay em đã dùng gì")
    apply_window_icon(win)
    win.configure(bg=PALETTE["bg"])
    win.minsize(680, 520)
    try:
        win.attributes("-alpha", 0.96)
    except Exception:
        pass
    _center_window(win, 740, 580)
    win.lift()

    header = tk.Frame(win, bg=PALETTE["card"], padx=18, pady=12)
    header.pack(fill="x")
    title_var = tk.StringVar(value="Hôm nay em đã dùng gì")
    tk.Label(header, textvariable=title_var, font=("Segoe UI", 14, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(side="left")

    notebook = ttk.Notebook(win)
    notebook.pack(fill="both", expand=True, padx=14, pady=12)

    # Tab 1: Hôm nay
    tab_report = tk.Frame(notebook, bg=PALETTE["bg"], padx=10, pady=10)
    notebook.add(tab_report, text=" Hôm nay ")

    cards_row = tk.Frame(tab_report, bg=PALETTE["bg"])
    cards_row.pack(fill="x", pady=(0, 10))
    stat_vars = {
        "today": tk.StringVar(value="--"),
        "week": tk.StringVar(value="--"),
        "blocked": tk.StringVar(value="0"),
        "pending": tk.StringVar(value="0"),
    }
    for label, key, color in [
        ("Hôm nay", "today", PALETTE["primary"]),
        ("Tuần này", "week", PALETTE["success"]),
        ("Đã chặn", "blocked", PALETTE["warning"]),
        ("Chờ duyệt", "pending", PALETTE["primary"]),
    ]:
        c = tk.Frame(cards_row, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=12, pady=10)
        c.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(c, text=label, font=("Segoe UI", 8, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
        tk.Label(c, textvariable=stat_vars[key], font=("Segoe UI", 14, "bold"), fg=color, bg=PALETTE["card"]).pack(anchor="w", pady=(2, 0))

    chart_box = tk.Frame(tab_report, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=12, pady=10)
    chart_box.pack(fill="x", pady=(0, 10))
    tk.Label(chart_box, text="7 ngày gần nhất (phút)", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
    chart_canvas = tk.Canvas(chart_box, height=130, bg=PALETTE["card"], highlightthickness=0)
    chart_canvas.pack(fill="x", pady=(4, 0))

    lists_row = tk.Frame(tab_report, bg=PALETTE["bg"])
    lists_row.pack(fill="both", expand=True)

    app_box = tk.Frame(lists_row, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=10, pady=8)
    app_box.pack(side="left", fill="both", expand=True, padx=(0, 6))
    tk.Label(app_box, text="Ứng dụng", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
    app_tree = ttk.Treeview(app_box, columns=("name", "time"), show="headings", height=6)
    app_tree.heading("name", text="Tên")
    app_tree.heading("time", text="Thời lượng")
    app_tree.column("name", width=170)
    app_tree.column("time", width=95, anchor="e")
    app_tree.pack(fill="both", expand=True, pady=(4, 0))

    dom_box = tk.Frame(lists_row, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=10, pady=8)
    dom_box.pack(side="left", fill="both", expand=True, padx=(6, 0))
    tk.Label(dom_box, text="Trang web", font=("Segoe UI", 9, "bold"), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
    dom_tree = ttk.Treeview(dom_box, columns=("domain", "count"), show="headings", height=6)
    dom_tree.heading("domain", text="Tên miền")
    dom_tree.heading("count", text="Lượt")
    dom_tree.column("domain", width=170)
    dom_tree.column("count", width=80, anchor="e")
    dom_tree.pack(fill="both", expand=True, pady=(4, 0))

    # Tab 2: Nhật ký thay đổi luật
    tab_audit = tk.Frame(notebook, bg=PALETTE["bg"], padx=10, pady=10)
    notebook.add(tab_audit, text=" Nhật ký luật ")
    audit_tree = ttk.Treeview(tab_audit, columns=("time", "actor", "action", "summary"), show="headings", height=16)
    audit_tree.heading("time", text="Thời gian")
    audit_tree.heading("actor", text="Người sửa")
    audit_tree.heading("action", text="Thay đổi")
    audit_tree.heading("summary", text="Chi tiết")
    audit_tree.column("time", width=125)
    audit_tree.column("actor", width=145)
    audit_tree.column("action", width=165)
    audit_tree.column("summary", width=230)
    audit_tree.pack(fill="both", expand=True)

    # Tab 3: Yêu cầu
    tab_reqs = tk.Frame(notebook, bg=PALETTE["bg"], padx=10, pady=10)
    notebook.add(tab_reqs, text=" Yêu cầu ")
    req_tree = ttk.Treeview(tab_reqs, columns=("time", "type", "status", "note"), show="headings", height=16)
    req_tree.heading("time", text="Thời gian")
    req_tree.heading("type", text="Nội dung")
    req_tree.heading("status", text="Trạng thái")
    req_tree.heading("note", text="Phản hồi")
    req_tree.column("time", width=125)
    req_tree.column("type", width=190)
    req_tree.column("status", width=95)
    req_tree.column("note", width=250)
    req_tree.pack(fill="both", expand=True)

    status_var = tk.StringVar(value="Đang tải...")

    def _draw_bars(daily_items: list[dict[str, Any]]) -> None:
        chart_canvas.delete("all")
        width = max(540, chart_canvas.winfo_width() or 640)
        if not daily_items:
            chart_canvas.create_text(width // 2, 65, text="Chưa có dữ liệu", fill=PALETTE["muted"], font=("Segoe UI", 9))
            return
        max_min = max([float(d.get("duration_minutes") or 0) for d in daily_items] + [1.0])
        pad_x = 24
        step = max(200, width - pad_x * 2) / max(1, len(daily_items))
        bar_w = min(40, max(14, step * 0.55))
        for idx, item in enumerate(daily_items):
            mins = float(item.get("duration_minutes") or 0)
            cx = pad_x + idx * step + step / 2
            bar_h = int((mins / max_min) * 74)
            y1 = 100
            y0 = max(18, y1 - bar_h)
            chart_canvas.create_rectangle(cx - bar_w / 2, y0, cx + bar_w / 2, y1, fill=PALETTE["primary"], outline="")
            chart_canvas.create_text(cx, y0 - 8, text=f"{int(round(mins))}p", fill=PALETTE["text"], font=("Segoe UI", 8, "bold"))
            chart_canvas.create_text(cx, 116, text=str(item.get("date") or "")[-5:], fill=PALETTE["muted"], font=("Segoe UI", 8))

    def _refresh() -> None:
        try:
            summary = summarize_report_for_child(ipc_client.get_report(days=days))
            title_var.set(f"Hôm nay {summary['child_name']} đã dùng gì")
            stat_vars["today"].set(summary["today_text"])
            stat_vars["week"].set(summary["week_text"])
            stat_vars["blocked"].set(str(summary["total_blocked"]))
            stat_vars["pending"].set(str(summary["pending_requests"]))
            _draw_bars(summary["daily_usage"])

            for tv in (app_tree, dom_tree, req_tree):
                for rid in tv.get_children():
                    tv.delete(rid)
            for item in summary["top_apps"]:
                app_tree.insert("", "end", values=(item.get("subject", ""), format_duration_vi(item.get("duration_sec"))))
            for item in summary["top_domains"]:
                dom_tree.insert("", "end", values=(item.get("subject", ""), item.get("count", 0)))

            smap = {"pending": "Chờ duyệt", "approved": "Đã duyệt", "rejected": "Từ chối"}
            for rq in summary["recent_requests"]:
                rt = f"+{rq.get('requested_minutes') or 15}p" if rq.get("request_type") == "extra_time" else str(rq.get("subject") or "")
                req_tree.insert("", "end", values=(str(rq.get("created_at") or "").replace("T", " ")[:16], rt, smap.get(str(rq.get("status") or ""), ""), str(rq.get("parent_note") or "—")))

            audit_data = ipc_client.get_audit(page=1, page_size=50)
            for rid in audit_tree.get_children():
                audit_tree.delete(rid)
            for entry in audit_data.get("items") or []:
                f = format_audit_entry_vi(entry)
                audit_tree.insert("", "end", values=(f["time"][:16], f["actor"], f["action_label"], f["summary"]))

            status_var.set("Ngoại tuyến" if summary["offline_fallback"] else "Đã đồng bộ")
        except IPCClientError as exc:
            status_var.set(str(exc))

    footer = tk.Frame(win, bg=PALETTE["bg"], padx=14, pady=8)
    footer.pack(fill="x")
    tk.Label(footer, textvariable=status_var, font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(side="left")
    _styled_button(footer, "Đóng", win.destroy).pack(side="right", padx=(8, 0))
    _styled_button(footer, "Làm mới", _refresh, tone="primary").pack(side="right")

    win.after(100, _refresh)
    return win
