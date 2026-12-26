"""[D1.5] Màn hình minh bạch hai chiều 'Hôm nay em đã dùng gì' & Nhật ký thay đổi luật (F3, NT5).

Hiển thị chính xác cùng bộ dữ liệu báo cáo (GET /ipc/report -> GET /reports/device)
và nhật ký kiểm toán (GET /ipc/audit -> GET /audit/device) mà phụ huynh xem,
trình bày bằng ngôn ngữ thân thiện trẻ em kèm biểu đồ cột minh họa.
"""

from __future__ import annotations

from typing import Any

from agent.tray.dialogs import PALETTE, _center_window, _import_tk
from agent.tray.ipc_client import (
    IPCClient,
    IPCClientError,
    format_audit_entry_vi,
    format_duration_vi,
)


def summarize_report_for_child(report: dict[str, Any]) -> dict[str, Any]:
    """Chuẩn hóa dữ liệu báo cáo sang dạng thân thiện trẻ em (hỗ trợ cả online và offline fallback)."""
    today_sec = int(report.get("today_usage_sec") or 0)
    week_sec = int(report.get("week_usage_sec") or 0)
    blocked = report.get("blocked_summary") or {}
    daily = report.get("daily_usage") or []
    top_apps = report.get("top_apps") or []
    top_domains = report.get("top_domains") or []
    recent_requests = report.get("recent_requests") or []

    return {
        "child_name": str(report.get("child_name") or "Em"),
        "offline_fallback": bool(report.get("offline_fallback")),
        "today_text": format_duration_vi(today_sec),
        "week_text": format_duration_vi(week_sec),
        "total_blocked": int(blocked.get("total_blocked") or 0),
        "blocked_apps": int(blocked.get("blocked_apps") or 0),
        "blocked_domains": int(blocked.get("blocked_domains") or 0),
        "pending_requests": int(report.get("pending_requests_count") or 0),
        "daily_usage": list(daily),
        "top_apps": list(top_apps),
        "top_domains": list(top_domains),
        "recent_requests": list(recent_requests),
    }


def open_transparency_window(master: Any, ipc_client: IPCClient, days: int = 7) -> Any:
    """Mở cửa sổ đa tab 'Hôm nay em đã dùng gì' + 'Nhật ký thay đổi luật' (NT5)."""
    tk, ttk, _ = _import_tk()
    win = tk.Toplevel(master)
    win.title("KidGuard — Hôm nay em đã dùng gì (Minh bạch hai chiều NT5)")
    win.configure(bg=PALETTE["bg"])
    win.minsize(720, 560)
    _center_window(win, 780, 620)
    win.lift()

    header = tk.Frame(win, bg=PALETTE["primary_dark"], padx=20, pady=14)
    header.pack(fill="x")
    title_var = tk.StringVar(value="Hôm nay em đã dùng gì?")
    tk.Label(header, textvariable=title_var, font=("Segoe UI", 15, "bold"), fg="#FFFFFF", bg=PALETTE["primary_dark"]).pack(side="left")
    tk.Label(
        header,
        text="Em và phụ huynh luôn xem cùng một bộ dữ liệu minh bạch (NT5)",
        font=("Segoe UI", 9),
        fg="#D6ECFA",
        bg=PALETTE["primary_dark"],
    ).pack(side="left", padx=(14, 0))

    notebook = ttk.Notebook(win)
    notebook.pack(fill="both", expand=True, padx=14, pady=12)

    # --- Tab 1: Hôm nay em đã dùng gì ---
    tab_report = tk.Frame(notebook, bg=PALETTE["bg"], padx=10, pady=10)
    notebook.add(tab_report, text=" 📊 Hôm nay em đã dùng gì ")

    cards_row = tk.Frame(tab_report, bg=PALETTE["bg"])
    cards_row.pack(fill="x", pady=(0, 10))
    stat_vars = {
        "today": tk.StringVar(value="--"),
        "week": tk.StringVar(value="--"),
        "blocked": tk.StringVar(value="0"),
        "pending": tk.StringVar(value="0"),
    }
    card_specs = [
        ("Hôm nay", "today", PALETTE["primary"]),
        ("Tuần này", "week", PALETTE["success"]),
        ("Lần được nhắc/chặn", "blocked", PALETTE["warning"]),
        ("Yêu cầu đang chờ", "pending", PALETTE["primary_dark"]),
    ]
    for label, key, color in card_specs:
        c = tk.Frame(cards_row, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=12, pady=10)
        c.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(c, text=label, font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["card"]).pack(anchor="w")
        tk.Label(c, textvariable=stat_vars[key], font=("Segoe UI", 14, "bold"), fg=color, bg=PALETTE["card"]).pack(anchor="w", pady=(3, 0))

    chart_box = tk.Frame(tab_report, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=12, pady=10)
    chart_box.pack(fill="x", pady=(0, 10))
    tk.Label(chart_box, text="Biểu đồ thời lượng sử dụng 7 ngày gần nhất (phút)", font=("Segoe UI", 10, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
    chart_canvas = tk.Canvas(chart_box, height=135, bg="#FAFCFE", highlightthickness=0)
    chart_canvas.pack(fill="x", pady=(6, 0))

    lists_row = tk.Frame(tab_report, bg=PALETTE["bg"])
    lists_row.pack(fill="both", expand=True)

    app_box = tk.Frame(lists_row, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=10, pady=8)
    app_box.pack(side="left", fill="both", expand=True, padx=(0, 6))
    tk.Label(app_box, text="Top ứng dụng đã mở", font=("Segoe UI", 10, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
    app_tree = ttk.Treeview(app_box, columns=("name", "time"), show="headings", height=6)
    app_tree.heading("name", text="Ứng dụng")
    app_tree.heading("time", text="Thời lượng")
    app_tree.column("name", width=180)
    app_tree.column("time", width=110, anchor="e")
    app_tree.pack(fill="both", expand=True, pady=(4, 0))

    dom_box = tk.Frame(lists_row, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=10, pady=8)
    dom_box.pack(side="left", fill="both", expand=True, padx=(6, 0))
    tk.Label(dom_box, text="Top trang web đã truy cập (tên miền cấp hai)", font=("Segoe UI", 10, "bold"), fg=PALETTE["text"], bg=PALETTE["card"]).pack(anchor="w")
    dom_tree = ttk.Treeview(dom_box, columns=("domain", "count"), show="headings", height=6)
    dom_tree.heading("domain", text="Tên miền")
    dom_tree.heading("count", text="Lượt truy cập")
    dom_tree.column("domain", width=180)
    dom_tree.column("count", width=110, anchor="e")
    dom_tree.pack(fill="both", expand=True, pady=(4, 0))

    # --- Tab 2: Nhật ký thay đổi luật (Audit log) ---
    tab_audit = tk.Frame(notebook, bg=PALETTE["bg"], padx=10, pady=10)
    notebook.add(tab_audit, text=" 📜 Nhật ký thay đổi luật (Audit Log) ")

    tk.Label(
        tab_audit,
        text="Mọi thay đổi về giờ dùng, ứng dụng, trang web hoặc phản hồi của phụ huynh đều được ghi rõ tại đây (NT5):",
        font=("Segoe UI", 9),
        fg=PALETTE["muted"],
        bg=PALETTE["bg"],
    ).pack(anchor="w", pady=(0, 8))

    audit_tree = ttk.Treeview(tab_audit, columns=("time", "actor", "action", "summary"), show="headings", height=16)
    audit_tree.heading("time", text="Thời điểm (UTC)")
    audit_tree.heading("actor", text="Người thực hiện")
    audit_tree.heading("action", text="Hành động")
    audit_tree.heading("summary", text="Chi tiết thay đổi")
    audit_tree.column("time", width=135)
    audit_tree.column("actor", width=155)
    audit_tree.column("action", width=175)
    audit_tree.column("summary", width=250)
    audit_tree.pack(fill="both", expand=True)

    # --- Tab 3: Yêu cầu của em ---
    tab_reqs = tk.Frame(notebook, bg=PALETTE["bg"], padx=10, pady=10)
    notebook.add(tab_reqs, text=" 💬 Yêu cầu của em (NT3) ")
    req_tree = ttk.Treeview(tab_reqs, columns=("time", "type", "status", "note"), show="headings", height=16)
    req_tree.heading("time", text="Thời điểm")
    req_tree.heading("type", text="Nội dung yêu cầu")
    req_tree.heading("status", text="Trạng thái")
    req_tree.heading("note", text="Phản hồi phụ huynh")
    req_tree.column("time", width=135)
    req_tree.column("type", width=210)
    req_tree.column("status", width=105)
    req_tree.column("note", width=260)
    req_tree.pack(fill="both", expand=True)

    status_bar_var = tk.StringVar(value="Đang tải dữ liệu minh bạch...")

    def _draw_daily_bars(daily_items: list[dict[str, Any]]) -> None:
        chart_canvas.delete("all")
        width = max(560, chart_canvas.winfo_width() or 680)
        height = 135
        if not daily_items:
            chart_canvas.create_text(width // 2, height // 2, text="Chưa có dữ liệu sử dụng trong 7 ngày qua.", fill=PALETTE["muted"], font=("Segoe UI", 10))
            return
        max_min = max([float(d.get("duration_minutes") or 0) for d in daily_items] + [1.0])
        pad_x = 24
        usable_w = max(200, width - pad_x * 2)
        step = usable_w / max(1, len(daily_items))
        bar_w = min(46, max(16, step * 0.55))

        for idx, item in enumerate(daily_items):
            mins = float(item.get("duration_minutes") or 0)
            date_lbl = str(item.get("date") or "")[-5:]
            cx = pad_x + idx * step + step / 2
            bar_h = int((mins / max_min) * 78)
            y1 = 104
            y0 = max(20, y1 - bar_h)
            chart_canvas.create_rectangle(
                cx - bar_w / 2,
                y0,
                cx + bar_w / 2,
                y1,
                fill=PALETTE["primary"],
                outline="",
            )
            chart_canvas.create_text(cx, y0 - 9, text=f"{int(round(mins))}p", fill=PALETTE["text"], font=("Segoe UI", 8, "bold"))
            chart_canvas.create_text(cx, 120, text=date_lbl, fill=PALETTE["muted"], font=("Segoe UI", 8))

    def _refresh() -> None:
        try:
            raw_report = ipc_client.get_report(days=days)
            summary = summarize_report_for_child(raw_report)
            title_var.set(f"Hôm nay {summary['child_name']} đã dùng gì?")
            stat_vars["today"].set(summary["today_text"])
            stat_vars["week"].set(summary["week_text"])
            stat_vars["blocked"].set(str(summary["total_blocked"]))
            stat_vars["pending"].set(str(summary["pending_requests"]))

            _draw_daily_bars(summary["daily_usage"])

            for tv in (app_tree, dom_tree, req_tree):
                for row_id in tv.get_children():
                    tv.delete(row_id)

            for item in summary["top_apps"]:
                app_tree.insert("", "end", values=(item.get("subject", ""), format_duration_vi(item.get("duration_sec"))))
            for item in summary["top_domains"]:
                dom_tree.insert("", "end", values=(item.get("subject", ""), f"{item.get('count', 0)} lượt"))

            status_map = {"pending": "Đang chờ", "approved": "Đã duyệt", "rejected": "Từ chối"}
            for rq in summary["recent_requests"]:
                rtype = (
                    f"Xin thêm {rq.get('requested_minutes') or 15}p"
                    if rq.get("request_type") == "extra_time"
                    else f"Chặn nhầm: {rq.get('subject') or ''}"
                )
                req_tree.insert(
                    "",
                    "end",
                    values=(
                        str(rq.get("created_at") or "").replace("T", " ")[:19],
                        rtype,
                        status_map.get(str(rq.get("status") or ""), str(rq.get("status") or "")),
                        str(rq.get("parent_note") or "—"),
                    ),
                )

            audit_data = ipc_client.get_audit(page=1, page_size=50)
            for row_id in audit_tree.get_children():
                audit_tree.delete(row_id)
            for entry in audit_data.get("items") or []:
                fmt = format_audit_entry_vi(entry)
                audit_tree.insert("", "end", values=(fmt["time"], fmt["actor"], fmt["action_label"], fmt["summary"]))

            if summary["offline_fallback"]:
                status_bar_var.set("Đang hiển thị dữ liệu cục bộ ngoại tuyến (sẽ đồng bộ đầy đủ khi có mạng).")
            else:
                status_bar_var.set("Đã đồng bộ dữ liệu minh bạch mới nhất từ OGK-Server.")
        except IPCClientError as exc:
            status_bar_var.set(f"Không tải được dữ liệu: {exc}")

    footer = tk.Frame(win, bg=PALETTE["bg"], padx=14, pady=8)
    footer.pack(fill="x")
    tk.Label(footer, textvariable=status_bar_var, font=("Segoe UI", 9), fg=PALETTE["muted"], bg=PALETTE["bg"]).pack(side="left")
    ttk.Button(footer, text="Đóng", command=win.destroy).pack(side="right", padx=(8, 0))
    ttk.Button(footer, text="Làm mới", command=_refresh).pack(side="right")

    win.after(100, _refresh)
    return win
