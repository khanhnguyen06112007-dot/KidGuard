"""Bộ kiểm thử tích hợp End-to-End cho Giai đoạn 3 (Đức: D1–D4).

Xác minh:
- [D1.1–D1.5] Tray UI IPC client, TrayController, biểu tượng Pillow, khung giờ hôm nay,
  thông báo giải thích NT4, phản hồi yêu cầu NT3, tóm tắt báo cáo/audit NT5 và chống ẩn F5.
- [D2.1–D2.4] Dashboard Phụ huynh Web Responsive (SSR Jinja2 + Static), CSRF, khóa tạm 15p
  sau 5 lần sai, chống IDOR (parent vs child-view), lưới lịch 7x48, báo cáo & nút xóa dữ liệu.
- [D3.1–D3.2] Độ đầy đủ của PRIVACY.md (bảng F3, Nghị định 13/2023, fail-closed) và README.md.
- [D4.1] Luồng toàn trình E2E: Dashboard -> Server TLS 1.2+ -> Service (Cert Pinning + WS) -> Tray IPC.
"""

from __future__ import annotations

import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from agent.service.config import AgentConfig
from agent.service.local_store import LocalStore
from agent.service.sync_client import PinnedTransport, SyncClient, load_pinning_metadata
from agent.service.time_enforcer import TimeEnforcer
from agent.service.win_service import OGKAgentRuntime
from agent.tray.ipc_client import (
    IPCClient,
    TrayController,
    format_audit_entry_vi,
    format_duration_vi,
    format_notification_vi,
)
from agent.tray.transparency_ui import summarize_report_for_child
from agent.tray.tray_app import compute_icon_state, create_tray_icon_image
from scripts.generate_certs import generate_lab_certs
from server.config import clear_settings_cache
from server.database import create_db_engine, get_db, init_db, seed_domain_categories
from server.main import create_app
from server.security import generate_aes_gcm_key_b64, ip_rate_limiter
from shared.constants import default_policy_rules

REPO_ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(host: str, port: int, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.08)
    raise RuntimeError(f"Server không lắng nghe trên {host}:{port} sau {timeout}s.")


@pytest.fixture()
def isolated_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    hmac_secret = secrets.token_hex(32)
    monkeypatch.setenv("AES_GCM_KEY_B64", generate_aes_gcm_key_b64())
    monkeypatch.setenv("AGENT_LOCAL_AES_KEY_B64", generate_aes_gcm_key_b64())
    monkeypatch.setenv("POLICY_HMAC_SECRET", hmac_secret)
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("SESSION_SECRET_KEY", secrets.token_hex(32))
    clear_settings_cache()
    ip_rate_limiter.reset()

    db_file = tmp_path / "e2e_stage3.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(eng)
    session_factory = sessionmaker(bind=eng, future=True)
    with session_factory() as db:
        seed_domain_categories(db)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app = create_app()
    app.dependency_overrides[get_db] = override_get_db

    yield {
        "app": app,
        "engine": eng,
        "session_factory": session_factory,
        "hmac_secret": hmac_secret,
        "tmp_path": tmp_path,
    }

    eng.dispose()
    clear_settings_cache()
    ip_rate_limiter.reset()


def test_d1_tray_ipc_client_controller_and_f5_anti_stealth(tmp_path: Path) -> None:
    """[D1.1–D1.5] Kiểm thử IPCClient, TrayController, khung giờ hôm nay, NT4 và chống ẩn F5."""
    # 1) Khung giờ cho phép hôm nay từ lịch 7x48 (D1.2)
    rules = default_policy_rules("6-11")
    custom_day = [0] * 48
    for s in range(16, 23):  # 08:00 - 11:30
        custom_day[s] = 1
    for s in range(28, 34):  # 14:00 - 17:00
        custom_day[s] = 1
    rules["weekly_schedule"] = [list(custom_day) for _ in range(7)]
    te = TimeEnforcer(policy_rules=rules)
    assert te.today_allowed_windows() == ["08:00 - 11:30", "14:00 - 17:00"]
    assert te.get_status()["today_allowed_windows"] == ["08:00 - 11:30", "14:00 - 17:00"]

    # 2) Biểu tượng khay Pillow & trạng thái tooltip (NT1)
    for state in ("active", "warning", "locked", "offline"):
        img = create_tray_icon_image(state, size=64)
        assert img.size == (64, 64)
        assert img.mode == "RGBA"
    assert compute_icon_state(None)[0] == "offline"
    assert compute_icon_state({"paired": True, "time": {"locked": True, "lock_reason": "Hết giờ"}})[0] == "locked"
    assert compute_icon_state({"paired": True, "time": {"locked": False, "in_grace_period": True, "grace_remaining_sec": 45}})[0] == "warning"
    assert compute_icon_state({"paired": True, "time": {"locked": False, "remaining_sec": 3600}})[0] == "active"

    # 3) Khởi động OGKAgentRuntime thật với IPC loopback và kiểm thử IPCClient + TrayController
    data_dir = tmp_path / "agent_data"
    cfg = AgentConfig(
        data_dir=data_dir,
        server_url="https://127.0.0.1:8443",
        pinning_path=tmp_path / "pinning.json",
        server_cert_sha256="",
        policy_hmac_secret="",
        ipc_host="127.0.0.1",
        ipc_port=_free_port(),
    )
    runtime = OGKAgentRuntime(
        cfg,
        enable_dns=False,
        enable_ws=False,
        enable_ipc=True,
        enforce_f5=True,
        tray_startup_grace_sec=10.0,
        tray_heartbeat_timeout_sec=10.0,
        enforce_tick_sec=0.05,
    )
    runtime.start()
    try:
        assert runtime.ipc_server is not None
        assert runtime.ipc_token_path is not None and runtime.ipc_token_path.is_file()

        with IPCClient(
            host="127.0.0.1",
            port=runtime.ipc_server.bound_port,
            token_path=runtime.ipc_token_path,
        ) as ipc:
            received_notifs: list[dict] = []
            controller = TrayController(
                ipc,
                heartbeat_interval_sec=0.5,
                poll_interval_sec=0.2,
                idle_fn=lambda: 12.5,
                session_locked_fn=lambda: False,
                on_notification=received_notifs.append,
            )

            # Đẩy thử 1 thông báo chặn web NT4 & 1 thông báo ân hạn 60s
            runtime.push_notification(
                {
                    "type": "blocked_domain",
                    "second_level_domain": "blocked-game.test",
                    "subject": "blocked-game.test",
                    "reason": "Thuộc nhóm trò chơi bị chặn theo chính sách.",
                    "rule_author": "Bố Minh",
                }
            )
            runtime.push_notification(
                {
                    "type": "grace_period",
                    "subject": "grace_period_started",
                    "grace_remaining_sec": 60,
                    "reason": "Còn 60 giây để lưu bài.",
                    "rule_author": "Bố Minh",
                }
            )

            res = controller.poll_once()
            assert res["connected"] is True
            assert res["heartbeat_sent"] is True
            assert res["status"]["time"]["today_allowed_windows"] == ["07:00 - 21:00"]
            assert res["status"]["tray_watchdog"]["tray_visible"] is True

            # Kiểm tra định dạng giải thích minh bạch NT4 & thời lượng tiếng Việt
            block_notifs = [n for n in received_notifs if n.get("type") == "blocked_domain"]
            assert len(block_notifs) == 1
            fmt = format_notification_vi(block_notifs[0])
            assert fmt["kind"] == "block"
            assert fmt["subject"] == "blocked-game.test"
            assert fmt["rule_author"] == "Bố Minh"
            assert fmt["can_appeal"] is True
            assert "1 giờ 30 phút" == format_duration_vi(5400)

            # Kiểm tra F5 anti-stealth: khi biểu tượng khay không thể hiển thị -> Service tự dừng
            hb_stop = ipc.send_heartbeat(tray_visible=False)
            assert hb_stop["ok"] is False
            assert hb_stop["tray_watchdog"]["should_stop"] is True

            deadline = time.monotonic() + 3.0
            while runtime.is_running and time.monotonic() < deadline:
                time.sleep(0.05)
            assert runtime.is_running is False
            assert runtime.stop_reason == "tray_ui_not_visible"
    finally:
        runtime.stop()


def test_d2_dashboard_ssr_auth_csrf_lockout_and_anti_idor(isolated_app) -> None:
    """[D2.1–D2.4] Kiểm thử Dashboard HTML Responsive, CSRF, khóa 15p và chống IDOR 3 vai trò."""
    app = isolated_app["app"]
    anon = TestClient(app, base_url="https://testserver")

    # Chưa đăng nhập -> chuyển hướng về /login; các tài sản tĩnh phục vụ chuẩn
    assert anon.get("/", follow_redirects=False).status_code == 302
    assert anon.get("/dashboard", follow_redirects=False).headers["location"] == "/login"
    assert anon.get("/login").status_code == 200
    assert anon.get("/register").status_code == 200
    assert anon.get("/static/css/style.css").status_code == 200
    assert anon.get("/static/js/app.js").status_code == 200

    # Đăng ký Phụ huynh 1 + tạo trẻ 1 + tạo tài khoản child-view (NT5)
    p1 = TestClient(app, base_url="https://testserver")
    reg1 = p1.post(
        "/auth/register",
        json={"email": "parent1@example.com", "password": "ParentPass@2026", "full_name": "Bố Minh"},
    )
    assert reg1.status_code == 201
    h1 = {"X-CSRF-Token": reg1.json()["csrf_token"]}

    c1 = p1.post("/auth/children", json={"name": "Bé An", "age_group": "6-11"}, headers=h1).json()
    ca = p1.post(
        f"/auth/children/{c1['id']}/child-account",
        json={"email": "bean@example.com", "password": "ChildPass@2026"},
        headers=h1,
    )
    assert ca.status_code == 201

    # Đăng ký Phụ huynh 2 + tạo trẻ 2
    p2 = TestClient(app, base_url="https://testserver")
    reg2 = p2.post(
        "/auth/register",
        json={"email": "parent2@example.com", "password": "ParentPass@2026", "full_name": "Mẹ Hoa"},
    )
    assert reg2.status_code == 201
    h2 = {"X-CSRF-Token": reg2.json()["csrf_token"]}
    c2 = p2.post("/auth/children", json={"name": "Bé Bình", "age_group": "6-11"}, headers=h2).json()

    # Phụ huynh 1 xem đủ 3 trang Dashboard của Bé An
    dash_html = p1.get(f"/dashboard?child_id={c1['id']}")
    assert dash_html.status_code == 200
    assert "Bé An" in dash_html.text
    assert "Tạo mã ghép 8 ký tự" in dash_html.text

    pol_html = p1.get(f"/dashboard/children/{c1['id']}/policy")
    assert pol_html.status_code == 200
    assert "schedule-grid" in pol_html.text
    assert "SHA-256" in pol_html.text
    assert "tongdai111.vn" in pol_html.text

    rep_html = p1.get(f"/dashboard/children/{c1['id']}/reports")
    assert rep_html.status_code == 200
    assert "chart-daily" in rep_html.text
    assert "Xóa toàn bộ dữ liệu của con tôi" in rep_html.text
    assert "XOA DU LIEU" in rep_html.text

    # Chống IDOR trên cả HTML routes: Phụ huynh 1 không được xem trang của Bé Bình
    assert p1.get(f"/dashboard?child_id={c2['id']}").status_code == 403
    assert p1.get(f"/dashboard/children/{c2['id']}/policy").status_code == 403
    assert p1.get(f"/dashboard/children/{c2['id']}/reports").status_code == 403

    # Tài khoản child-view (Bé An) xem được báo cáo & audit của mình (NT5) nhưng bị chặn ghi & chặn IDOR
    child_client = TestClient(app, base_url="https://testserver")
    clogin = child_client.post(
        "/auth/login",
        json={"email": "bean@example.com", "password": "ChildPass@2026"},
    )
    assert clogin.status_code == 200
    ch = {"X-CSRF-Token": clogin.json()["csrf_token"]}
    child_home = child_client.get("/dashboard")
    assert child_home.status_code == 200
    assert "child-chart-daily" in child_home.text
    assert "Hôm nay em đã dùng gì" in child_home.text
    assert "Tạo mã ghép 8 ký tự" not in child_home.text

    child_rep = child_client.get(f"/dashboard/children/{c1['id']}/reports")
    assert child_rep.status_code == 200
    assert "Xóa toàn bộ dữ liệu của con tôi" not in child_rep.text
    assert child_client.get(f"/dashboard/children/{c2['id']}/reports").status_code == 403
    assert child_client.delete(f"/children/{c1['id']}/data", headers=ch).status_code == 403

    # Chống CSRF: thao tác ghi không có header X-CSRF-Token phải bị HTTP 403
    assert p1.post("/enroll/code", json={"child_id": c1["id"]}).status_code == 403

    # Khóa tạm 15 phút sau 5 lần đăng nhập sai (HTTP 423)
    lock_client = TestClient(app, base_url="https://testserver")
    for attempt in range(5):
        resp = lock_client.post(
            "/auth/login",
            json={"email": "parent2@example.com", "password": "WrongPassword999"},
        )
        if attempt < 4:
            assert resp.status_code == 401
        else:
            assert resp.status_code == 423
            assert "Retry-After" in resp.headers


def test_d4_full_e2e_server_service_tray_dashboard_flow(isolated_app) -> None:
    """[D4.1] Luồng toàn trình E2E qua TLS 1.2+ Cert Pinning, WebSocket < 5s, IPC & Dashboard."""
    app = isolated_app["app"]
    hmac_secret = isolated_app["hmac_secret"]
    tmp_path: Path = isolated_app["tmp_path"]

    certs_dir = tmp_path / "certs"
    generate_lab_certs(certs_dir)
    pin_meta = load_pinning_metadata(certs_dir / "pinning.json")
    server_port = _free_port()

    uvi_config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=server_port,
        ssl_certfile=str(certs_dir / "server.crt"),
        ssl_keyfile=str(certs_dir / "server.key"),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
        log_level="error",
    )
    uvi_server = uvicorn.Server(uvi_config)
    srv_thread = threading.Thread(target=uvi_server.run, daemon=True)
    srv_thread.start()
    _wait_for_port("127.0.0.1", server_port)

    runtime: OGKAgentRuntime | None = None
    transport: PinnedTransport | None = None
    try:
        # 1) Phụ huynh đăng ký, tạo trẻ & tạo mã ghép 8 ký tự trên Dashboard/Server
        parent = TestClient(app, base_url="https://testserver")
        reg = parent.post(
            "/auth/register",
            json={"email": "e2e_parent@example.com", "password": "ParentPass@2026", "full_name": "Mẹ Lan"},
        )
        assert reg.status_code == 201
        ph = {"X-CSRF-Token": reg.json()["csrf_token"]}
        child = parent.post("/auth/children", json={"name": "Bé Nam", "age_group": "6-11"}, headers=ph).json()
        code_resp = parent.post("/enroll/code", json={"child_id": child["id"]}, headers=ph).json()
        assert len(code_resp["code"]) == 8
        assert code_resp["expires_at"].endswith(("Z", "+00:00"))

        # 2) Khởi chạy OGKAgentRuntime kết nối tới OGK-Server bằng TLS 1.2+ Cert Pinning + WS
        data_dir = tmp_path / "agent_e2e"
        store = LocalStore(data_dir / "agent_cache.db")
        cfg = AgentConfig(
            data_dir=data_dir,
            server_url=f"https://127.0.0.1:{server_port}",
            pinning_path=certs_dir / "pinning.json",
            server_cert_sha256=pin_meta["server_cert_sha256"],
            policy_hmac_secret=hmac_secret,
            ipc_host="127.0.0.1",
            ipc_port=_free_port(),
        )
        transport = PinnedTransport(
            cfg.server_url,
            pin_meta["server_cert_sha256"],
            ca_cert_path=certs_dir / "ca.crt",
            pinned_spki_sha256_b64=pin_meta["server_spki_sha256_b64"],
        )
        runtime = OGKAgentRuntime(
            cfg,
            store=store,
            enable_dns=False,
            enable_ws=True,
            enable_ipc=True,
            enforce_f5=False,
            enforce_tick_sec=0.2,
            sync_interval_sec=60.0,
        )
        # Gắn SyncClient với ca.crt của phòng lab tạm
        runtime.sync_client = SyncClient(
            transport,
            store,
            policy_hmac_secret=hmac_secret,
            require_policy_hmac=True,
            offline_monitor=runtime.offline_monitor,
            on_policy_updated=runtime.apply_policy,
            on_server_time=runtime.time_enforcer.sync_server_time,
            on_command=runtime.handle_command,
            on_wipe_local_data=runtime._handle_wipe_local_data,
        )
        runtime.start()
        assert runtime.ipc_server is not None

        with IPCClient(
            host="127.0.0.1",
            port=runtime.ipc_server.bound_port,
            token_path=runtime.ipc_token_path,
        ) as ipc:
            feedback_received: list[dict] = []
            controller = TrayController(
                ipc,
                heartbeat_interval_sec=0.5,
                poll_interval_sec=0.2,
                request_poll_interval_sec=0.1,
                on_request_feedback=feedback_received.append,
            )

            # 3) Tray UI ghép đôi bằng mã 8 ký tự qua IPC -> mở WebSocket thời gian thực
            enrolled = ipc.enroll(code_resp["code"], device_name="Win11-BeNam")
            device_id = enrolled["device_id"]
            assert runtime.sync_client.wait_ws_connected(timeout=5.0) is True

            # 4) Phụ huynh cập nhật chính sách trên Dashboard -> Agent đồng bộ & xác minh HMAC
            new_rules = default_policy_rules("6-11")
            new_rules["weekday_quota_minutes"] = 75
            new_rules["rule_author"] = "Mẹ Lan"
            pol_upd = parent.put(
                f"/policy/children/{child['id']}",
                json={"rules": new_rules, "note": "Cập nhật lịch học kỳ mới"},
                headers=ph,
            )
            assert pol_upd.status_code == 200
            sync_res = runtime.run_single_sync_cycle()
            assert sync_res is not None and sync_res["online"] is True
            assert runtime.time_enforcer.get_status()["rule_author"] == "Mẹ Lan"

            # 5) Trẻ gửi 2 yêu cầu NT3 ('Xin thêm giờ' & 'Báo chặn nhầm') qua Tray IPC
            req_time = ipc.submit_request("extra_time", requested_minutes=15, reason="Làm nốt bài tập Toán")
            req_fp = ipc.submit_request("false_positive", subject="wiki.hcmus.edu.vn", reason="Trang học tập")
            assert req_time["status"] == "pending"
            assert req_fp["status"] == "pending"

            # Khởi tạo snapshot ban đầu cho RequestFeedbackTracker
            controller.poll_once()

            # Phụ huynh duyệt cả 2 yêu cầu từ Dashboard (kèm auto_allow & ghi chú phản hồi)
            rev1 = parent.post(
                f"/requests/{req_time['id']}/review",
                json={"decision": "approved", "parent_note": "Mẹ cộng thêm 15 phút học bài nhé", "grant_minutes": 15},
                headers=ph,
            )
            assert rev1.status_code == 200
            rev2 = parent.post(
                f"/requests/{req_fp['id']}/review",
                json={"decision": "approved", "parent_note": "Mẹ đã mở trang này", "auto_allow": True},
                headers=ph,
            )
            assert rev2.status_code == 200

            # Kiểm chứng lệnh add_15m đẩy qua WebSocket < 5s tới Service (+900s bonus)
            deadline = time.monotonic() + 5.0
            while runtime.time_enforcer.get_status()["bonus_sec"] < 900.0 and time.monotonic() < deadline:
                time.sleep(0.05)
            assert runtime.time_enforcer.get_status()["bonus_sec"] >= 900.0

            # Kiểm chứng TrayController phát hiện phản hồi của phụ huynh cho trẻ (NT3)
            time.sleep(0.15)
            controller.poll_once()
            assert len(feedback_received) == 2
            assert {fb["status"] for fb in feedback_received} == {"approved"}

            # 6) Agent ghi sự kiện & đồng bộ -> Kiểm chứng đồng nhất báo cáo & Audit Log (NT5)
            store.enqueue_event("app_stop", "code.exe", duration_sec=600)
            store.enqueue_event("domain_query", "khanacademy.org", duration_sec=0)
            store.enqueue_event("blocked_domain", "blocked-social.test", duration_sec=0)
            runtime.run_single_sync_cycle()

            parent_report = parent.get(f"/reports/children/{child['id']}?days=7").json()
            tray_report = ipc.get_report(days=7)
            assert tray_report["today_usage_sec"] == parent_report["today_usage_sec"] == 600
            assert tray_report["top_apps"] == parent_report["top_apps"]
            assert tray_report["top_domains"] == parent_report["top_domains"]
            assert tray_report["blocked_summary"]["blocked_domains"] == 1

            child_summary = summarize_report_for_child(tray_report)
            assert child_summary["child_name"] == "Bé Nam"
            assert child_summary["total_blocked"] == 1

            tray_audit = ipc.get_audit(page=1, page_size=20)
            assert tray_audit["total"] >= 3
            fmt_audit = format_audit_entry_vi(tray_audit["items"][0])
            assert fmt_audit["action_label"]

            # 7) Phụ huynh bấm 'Xóa toàn bộ dữ liệu của con tôi' -> xóa sạch Server & Agent cache (< 5s)
            store.enqueue_event("domain_query", "temp-local.org", duration_sec=0)
            assert store.count_unsynced_events() >= 1
            wipe_resp = parent.delete(f"/children/{child['id']}/data", headers=ph)
            assert wipe_resp.status_code == 200
            assert wipe_resp.json()["queued_wipe_commands"] == 1

            deadline = time.monotonic() + 5.0
            while (
                any(ev.get("subject") == "temp-local.org" for ev in store.get_unsynced_events())
                or runtime.time_enforcer.get_status()["bonus_sec"] > 0
            ) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not any(ev.get("subject") == "temp-local.org" for ev in store.get_unsynced_events())
            assert runtime.time_enforcer.get_status()["bonus_sec"] == 0.0
            assert parent.get(f"/reports/children/{child['id']}?days=7").json()["today_usage_sec"] == 0
    finally:
        if runtime is not None:
            runtime.stop()
        if transport is not None:
            transport.close()
        uvi_server.should_exit = True
        srv_thread.join(timeout=5.0)


def test_d3_privacy_and_readme_docs_complete() -> None:
    """[D3.1–D3.2] Xác minh PRIVACY.md và mục Hướng dẫn cài đặt & Sử dụng trong README.md."""
    privacy_path = REPO_ROOT / "PRIVACY.md"
    assert privacy_path.is_file()
    privacy_text = privacy_path.read_text(encoding="utf-8")
    for required in (
        "Trường dữ liệu",
        "Mục đích",
        "Thời hạn lưu",
        "Ai xem được",
        "duration_sec",
        "policy_id",
        "Nghị định 13/2023",
        "90 ngày",
        "fail-closed",
        "fail-open",
        "NT6",
        "Xóa toàn bộ dữ liệu của con tôi",
    ):
        assert required in privacy_text, f"PRIVACY.md thiếu mục bắt buộc: {required}"

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Đang chờ Đức cập nhật" not in readme_text
    for cmd_marker in (
        "generate_certs.py",
        "install_service.py",
        "agent.tray.tray_app",
        "127.0.0.1",
        "pytest",
    ):
        assert cmd_marker in readme_text, f"README.md thiếu hướng dẫn lệnh: {cmd_marker}"


def test_d4_bugfixes_online_dedup_policy_sync_noise_and_notifications(isolated_app) -> None:
    """Kiểm chứng hồi quy các bản vá: dedup thiết bị, badge Online/Offline, sync v, lọc rác OS, thông báo lệnh."""
    from agent.service.app_controller import AppController
    from server.models import Device

    app = isolated_app["app"]
    session_factory = isolated_app["session_factory"]
    tmp_path: Path = isolated_app["tmp_path"]

    # 1) Dedup device_fingerprint khi ghép đôi lại cùng child_id + Dashboard hiện 'Ngoại tuyến' khi không có WS
    parent = TestClient(app, base_url="https://testserver")
    reg = parent.post(
        "/auth/register",
        json={"email": "fix_parent@example.com", "password": "ParentPass@2026", "full_name": "Bố Sửa Lỗi"},
    )
    assert reg.status_code == 201
    ph = {"X-CSRF-Token": reg.json()["csrf_token"]}
    child = parent.post("/auth/children", json={"name": "Bé Khoa", "age_group": "6-11"}, headers=ph).json()

    code1 = parent.post("/enroll/code", json={"child_id": child["id"]}, headers=ph).json()["code"]
    code2 = parent.post("/enroll/code", json={"child_id": child["id"]}, headers=ph).json()["code"]

    agent = TestClient(app, base_url="https://testserver")
    e1 = agent.post("/enroll", json={"code": code1, "device_fingerprint": "fp-same-machine", "device_name": "VM-Win11"})
    e2 = agent.post("/enroll", json={"code": code2, "device_fingerprint": "fp-same-machine", "device_name": "VM-Win11"})
    assert e1.status_code == 201 and e2.status_code == 201
    d1_id, d2_id = e1.json()["device_id"], e2.json()["device_id"]

    with session_factory() as db:
        d1 = db.get(Device, d1_id)
        d2 = db.get(Device, d2_id)
        assert d1 is not None and d1.revoked is True
        assert d2 is not None and d2.revoked is False

    dash_html = parent.get(f"/dashboard?child_id={child['id']}").text
    assert "Ngoại tuyến" in dash_html
    assert "Đã thu hồi" in dash_html

    # 2) Lọc tiến trình nền Windows khỏi telemetry app_start/app_stop (nhưng vẫn chặn nếu phụ huynh cấu hình)
    rules = default_policy_rules("6-11")
    ac = AppController(policy_rules=rules)
    res_ac = ac.enforce_once(
        process_list=[
            {"pid": 100, "name": "RuntimeBroker.exe"},
            {"pid": 101, "name": "SearchHost.exe"},
            {"pid": 102, "name": "VBoxTray.exe"},
            {"pid": 103, "name": "code.exe"},
        ]
    )
    assert res_ac["active_app_names"] == ["code.exe"]

    # 3) handle_command đẩy thông báo parent_command cho add_15m & unlock
    notifs: list[dict] = []
    cfg = AgentConfig(
        data_dir=tmp_path / "notif_agent",
        server_url="https://127.0.0.1:8443",
        pinning_path=tmp_path / "pinning.json",
        server_cert_sha256="",
        policy_hmac_secret="",
        ipc_host="127.0.0.1",
        ipc_port=_free_port(),
    )
    rt = OGKAgentRuntime(cfg, enable_dns=False, enable_ws=False, enable_ipc=False, enforce_f5=False)
    try:
        orig_push = rt.push_notification
        rt.push_notification = lambda p: (notifs.append(p), orig_push(p))[1]
        assert rt.handle_command("add_15m", {"minutes": 15}) is True
        assert rt.handle_command("unlock", {}) is True
        cmds = [n.get("command_type") for n in notifs if n.get("type") == "parent_command"]
        assert cmds == ["add_15m", "unlock"]
    finally:
        rt.stop()

    # 4) Template reports.html & child_home.html dùng | tojson an toàn thay cho | safe
    rep_tmpl = (REPO_ROOT / "server" / "templates" / "reports.html").read_text(encoding="utf-8")
    child_tmpl = (REPO_ROOT / "server" / "templates" / "child_home.html").read_text(encoding="utf-8")
    assert "report_json | safe" not in rep_tmpl and "tojson" in rep_tmpl
    assert "report_json | safe" not in child_tmpl and "tojson" in child_tmpl
