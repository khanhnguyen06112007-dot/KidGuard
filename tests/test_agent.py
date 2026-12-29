"""Bộ kiểm thử nghiệm thu toàn diện cho OGK-Agent (Giai đoạn 2: N1–N6)."""

from __future__ import annotations

import base64
import copy
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import uvicorn
from dnslib import A, QTYPE, RCODE, RR, DNSRecord
from sqlalchemy.orm import sessionmaker

from agent.service.acl_setup import (
    build_icacls_command,
    dpapi_protect,
    dpapi_unprotect,
    verify_windows_acl,
)
from agent.service.app_controller import AppController, compute_file_sha256
from agent.service.config import (
    AgentConfig,
    OfflineExpiryMonitor,
    evaluate_offline_expiry,
)
from agent.service.dns_proxy import DomainPolicyEngine, LocalDNSProxyServer
from agent.service.ipc_server import LocalIPCServer
from agent.service.local_store import (
    LocalStore,
    PolicyIntegrityError,
    compute_policy_hmac,
)
from agent.service.sync_client import (
    CertificatePinningError,
    PinnedTransport,
    SyncClient,
    load_pinning_metadata,
)
from agent.service.time_enforcer import (
    TimeEnforcer,
    get_system_idle_seconds,
    is_session_locked,
)
from agent.service.win_service import OGKAgentRuntime, _HAS_PYWIN32_SERVICE
from scripts.generate_certs import generate_lab_certs
from scripts.install_service import build_install_plan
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


def _udp_dns_query(port: int, domain: str, qtype: str | int = "A") -> DNSRecord:
    q = DNSRecord.question(domain, "A" if isinstance(qtype, int) else qtype)
    if isinstance(qtype, int):
        q.questions[0].qtype = qtype
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        sock.sendto(q.pack(), ("127.0.0.1", port))
        data, _ = sock.recvfrom(4096)
    return DNSRecord.parse(data)


def test_n1_local_store_wal_dpapi_acl_and_offline_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[N1.1–N1.3] SQLite WAL, HMAC policy, NT2/idempotency, DPAPI/ACL & fail-closed offline."""
    store = LocalStore(tmp_path / "agent_cache.db")
    try:
        assert store.get_journal_mode() == "wal"

        # HMAC-SHA256 hợp lệ & phát hiện sửa lén DB
        rules = default_policy_rules("6-11")
        sig = compute_policy_hmac(1, 1, rules, "lab-hmac-secret")
        assert store.save_policy(
            1, 1, rules, sig, policy_id=10, hmac_secret="lab-hmac-secret", require_hmac=True
        )
        assert store.load_policy(hmac_secret="lab-hmac-secret", strict=True)["version"] == 1
        tampered = copy.deepcopy(rules)
        tampered["weekday_quota_minutes"] = 999
        store._conn.execute(
            "UPDATE policy_cache SET rules_json = ? WHERE id = 1",
            (json.dumps(tampered),),
        )
        store._conn.commit()
        with pytest.raises(PolicyIntegrityError):
            store.load_policy(hmac_secret="lab-hmac-secret", strict=True)

        # Hàng đợi sự kiện idempotency + chặn URL đầy đủ (NT2)
        store.enqueue_event("domain_query", "lms.hcmus.edu.vn", idempotency_key="idem-001")
        store.enqueue_event("domain_query", "facebook.com", idempotency_key="idem-001")
        unsynced = store.get_unsynced_events()
        assert len(unsynced) == 1 and unsynced[0]["subject"] == "hcmus.edu.vn"
        with pytest.raises(ValueError):
            store.enqueue_event("domain_query", "https://example.com/secret?a=1")

        # DPAPI & AES-GCM fallback từ biến môi trường (không hardcode)
        store.save_credentials("dev-1", 1, "jwt.access.secret", "kgr_refresh_secret", "fp-01")
        raw_acc = store._conn.execute(
            "SELECT value FROM kv_store WHERE key = 'access_token'"
        ).fetchone()[0]
        assert "jwt.access.secret" not in raw_acc
        assert store.load_credentials()["access_token"] == "jwt.access.secret"

        monkeypatch.delenv("AGENT_LOCAL_AES_KEY_B64", raising=False)
        with pytest.raises(RuntimeError):
            dpapi_protect("secret", prefer_aes_env=True)
        monkeypatch.setenv("AGENT_LOCAL_AES_KEY_B64", base64.b64encode(b"A" * 32).decode("ascii"))
        enc_aes = dpapi_protect("aes-test", prefer_aes_env=True)
        assert enc_aes.startswith("aesgcm:") and dpapi_unprotect(enc_aes) == "aes-test"

        # Lệnh icacls và inspect ACL
        icacls_cmd = build_icacls_command(tmp_path)
        assert "/inheritance:r" in icacls_cmd and "*S-1-5-18:(OI)(CI)F" in icacls_cmd
        assert verify_windows_acl(tmp_path)["exists"] is True

        # Chính sách hết hạn ngoại tuyến (mặc định fail-closed sau N=3 ngày, chống lùi đồng hồ)
        cfg = AgentConfig.from_env(env_file=None, environ={})
        assert cfg.expire_mode == "fail-closed" and cfg.expire_days == 3

        t0 = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
        assert not evaluate_offline_expiry(t0, expire_days=3, now=t0 + timedelta(days=2)).expired
        st_closed = evaluate_offline_expiry(
            t0, expire_mode="fail-closed", expire_days=3, now=t0 + timedelta(days=3)
        )
        assert st_closed.expired and st_closed.should_lock and st_closed.nt6_exempt_preserved
        st_open = evaluate_offline_expiry(
            t0, expire_mode="fail-open", expire_days=3, now=t0 + timedelta(days=3)
        )
        assert st_open.expired and st_open.bypass_restrictions and st_open.nt6_exempt_preserved

        fake_mono = [10.0]
        fake_now = [t0]
        mon = OfflineExpiryMonitor(
            store,
            expire_mode="fail-closed",
            expire_days=3,
            monotonic_fn=lambda: fake_mono[0],
            now_fn=lambda: fake_now[0],
        )
        mon.mark_online(t0)
        fake_now[0] = t0 - timedelta(days=5)
        fake_mono[0] = 10.0 + (3 * 86400 + 5)
        st_tamper = mon.tick_offline()
        assert st_tamper.clock_rollback_suspected and st_tamper.should_lock
    finally:
        store.close()


def test_n2_tls_pinning_enrollment_hmac_ws_offline_idempotency_and_wipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[N2.1–N2.3] TLS 1.2+ pinning, enrollment, refresh, HMAC, WS < 5s, offline & wipe."""
    cert_dir = tmp_path / "certs"
    generate_lab_certs(cert_dir)
    meta = load_pinning_metadata(cert_dir / "pinning.json")
    ca_crt = cert_dir / "ca.crt"
    valid_pin = meta["server_cert_sha256"]
    wrong_pin = ("a" if valid_pin[0] != "a" else "b") + valid_pin[1:]
    hmac_secret = secrets.token_hex(32)

    monkeypatch.setenv("AES_GCM_KEY_B64", generate_aes_gcm_key_b64())
    monkeypatch.setenv("POLICY_HMAC_SECRET", hmac_secret)
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("SESSION_SECRET_KEY", secrets.token_hex(32))
    clear_settings_cache()
    ip_rate_limiter.reset()

    db_file = tmp_path / "server.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(eng)
    sf = sessionmaker(bind=eng, future=True)
    with sf() as db:
        seed_domain_categories(db)

    def override_get_db():
        db = sf()
        try:
            yield db
        finally:
            db.close()

    app = create_app()
    app.dependency_overrides[get_db] = override_get_db

    port = _free_port()
    dead_port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(cert_dir / "server.crt"),
            ssl_keyfile=str(cert_dir / "server.key"),
            ssl_version=ssl.PROTOCOL_TLS_SERVER,
            lifespan="off",
            log_level="error",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"https://127.0.0.1:{port}"
    for _ in range(50):
        try:
            with httpx.Client(
                base_url=base_url, verify=str(ca_crt), trust_env=False, timeout=1.0
            ) as probe:
                if probe.get("/health").status_code == 200:
                    break
        except Exception:
            time.sleep(0.1)
    else:
        server.should_exit = True
        thread.join(timeout=3.0)
        eng.dispose()
        raise RuntimeError("Uvicorn TLS test server không khởi động kịp.")

    store = None
    client = None
    offline_client = None
    parent = None
    try:
        # Từ chối ngay khi sai SHA-256 fingerprint
        with PinnedTransport(base_url, wrong_pin, ca_cert_path=ca_crt) as bad_tr:
            with pytest.raises(CertificatePinningError):
                bad_tr.get("/health")

        parent = httpx.Client(base_url=base_url, verify=str(ca_crt), trust_env=False, timeout=5.0)
        r_reg = parent.post(
            "/auth/register",
            json={
                "email": "parent_agent_test@example.com",
                "password": "StrongPassword123!",
                "full_name": "Phu Huynh Test",
            },
        )
        assert r_reg.status_code == 201
        csrf = r_reg.json()["csrf_token"]
        r_child = parent.post(
            "/auth/children",
            json={"name": "Be Test", "age_group": "6-11"},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_child.status_code == 201
        child_id = r_child.json()["id"]
        r_code = parent.post(
            "/enroll/code",
            json={"child_id": child_id},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_code.status_code == 201
        enroll_code = r_code.json()["code"]

        store = LocalStore(tmp_path / "agent_cache.db")
        cmds: list[str] = []
        cmd_evt = threading.Event()
        wipe_evt = threading.Event()

        def on_cmd(cmd_type: str, _payload: dict) -> bool:
            cmds.append(cmd_type)
            if len(cmds) >= 2:
                cmd_evt.set()
            return True

        transport = PinnedTransport(base_url, valid_pin, ca_cert_path=ca_crt)
        client = SyncClient(
            transport,
            store,
            policy_hmac_secret=hmac_secret,
            require_policy_hmac=True,
            offline_monitor=OfflineExpiryMonitor(store),
            on_command=on_cmd,
            on_wipe_local_data=lambda _res: wipe_evt.set(),
        )
        enrolled = client.enroll(enroll_code, device_name="Pytest-PC")
        device_id = enrolled["device_id"]

        # Heartbeat + policy v1 HMAC + categories >= 200
        hb = client.send_heartbeat()
        assert hb["synced_policy"]["version"] == 1
        assert client.sync_domain_categories() >= 200

        # WebSocket gặp token sai (403/1008) tự refresh và nhận lệnh khẩn < 5s
        store.update_tokens("expired.ws.token")
        client.start_ws_listener(reconnect_delay_sec=0.1, recv_poll_timeout_sec=0.1)
        assert client.wait_ws_connected(timeout=5.0)
        t0 = time.monotonic()
        for cmd_type in ("lock_now", "unlock"):
            r_cmd = parent.post(
                "/commands",
                json={"device_id": device_id, "command_type": cmd_type},
                headers={"X-CSRF-Token": csrf},
            )
            assert r_cmd.status_code == 201 and r_cmd.json()["delivered_realtime"] is True
        assert cmd_evt.wait(timeout=5.0)
        assert (time.monotonic() - t0) < 5.0
        assert cmds[:2] == ["lock_now", "unlock"]

        # Chế độ ngoại tuyến + đồng bộ lô idempotency_key không trùng lặp
        store.enqueue_event("domain_query", "lms.hcmus.edu.vn", idempotency_key="ag-evt-1")
        store.enqueue_event("blocked_domain", "m.facebook.com", idempotency_key="ag-evt-2")
        offline_tr = PinnedTransport(
            f"https://127.0.0.1:{dead_port}", valid_pin, ca_cert_path=ca_crt, timeout=0.5
        )
        offline_client = SyncClient(offline_tr, store, policy_hmac_secret=hmac_secret)
        off_cycle = offline_client.run_sync_cycle()
        assert off_cycle["online"] is False and off_cycle["cached_policy"]["version"] == 1

        res1 = client.flush_offline_events()
        assert res1["accepted"] == 2 and res1["duplicates_skipped"] == 0
        store._conn.execute("UPDATE event_queue SET synced = 0")
        store._conn.commit()
        res2 = client.flush_offline_events()
        assert res2["accepted"] == 0 and res2["duplicates_skipped"] == 2

        # Lệnh wipe_local_data đẩy qua WS < 5s xóa sạch cache cục bộ
        store.enqueue_event("domain_query", "vnuhcm.edu.vn", idempotency_key="ag-evt-wipe")
        assert parent.delete(f"/children/{child_id}/data", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert wipe_evt.wait(timeout=5.0)
        assert store.count_unsynced_events() == 0
    finally:
        if parent is not None:
            parent.close()
        if offline_client is not None:
            offline_client.close()
        if client is not None:
            client.close()
        if store is not None:
            store.close()
        server.should_exit = True
        thread.join(timeout=5.0)
        eng.dispose()
        clear_settings_cache()
        ip_rate_limiter.reset()


def test_n3_f1_quota_3m_schedule_7x48_idle_5m_grace_60s_clock_rollback_3h_and_app_groups(
    tmp_path: Path,
) -> None:
    """[N3.1–N3.4] Quota 3p, lịch 7x48 <= 5s, idle 5p, ân hạn 60s, lùi giờ 3h & nhóm app."""
    assert get_system_idle_seconds() >= 0.0
    assert isinstance(is_session_locked(), bool)

    store = LocalStore(tmp_path / "f1.db")
    try:
        rules = default_policy_rules()
        rules["weekday_quota_minutes"] = 3
        rules["grace_period_sec"] = 60
        sched = [[1] * 48 for _ in range(7)]
        sched[0][0] = 0  # Thứ Hai 00:00-00:30 ngoài lịch
        rules["weekly_schedule"] = sched
        rules["app_rules"]["app_group_budgets"] = [
            {"group": "study", "daily_limit_minutes": None, "apps": ["code.exe"]},
            {"group": "games", "daily_limit_minutes": 45, "apps": ["game.exe"]},
        ]

        mono = [0.0]
        t_start = datetime(2026, 12, 28, 10, 0, 0).astimezone()
        wall = [t_start]
        idle = [0.0]
        sess_locked = [False]
        notifs: list[dict] = []
        locks: list[float] = []

        enforcer = TimeEnforcer(
            store=store,
            policy_rules=rules,
            lock_fn=lambda: locks.append(mono[0]),
            idle_fn=lambda: idle[0],
            session_locked_fn=lambda: sess_locked[0],
            on_notification=notifs.append,
            monotonic_fn=lambda: mono[0],
            local_now_fn=lambda: wall[0],
        )
        enforcer.sync_server_time(t_start.astimezone(timezone.utc), clock_skew_sec=0)

        # Active 60s, idle 300s (không cộng giờ), locked 120s (không cộng giờ)
        mono[0] = 60.0
        wall[0] = t_start + timedelta(seconds=60)
        enforcer.tick()
        assert enforcer.get_status()["used_sec"] == 60.0

        idle[0] = 300.0
        mono[0] = 360.0
        wall[0] = t_start + timedelta(seconds=360)
        enforcer.tick()
        assert enforcer.get_status()["used_sec"] == 60.0

        idle[0], sess_locked[0] = 0.0, True
        mono[0] = 480.0
        wall[0] = t_start + timedelta(seconds=480)
        enforcer.tick()
        assert enforcer.get_status()["used_sec"] == 60.0

        # Lùi đồng hồ 3 giờ -> quota không tăng và ghi nhận bất thường
        sess_locked[0] = False
        mono[0] = 481.0
        wall[0] = t_start - timedelta(hours=3)
        st_tamper = enforcer.tick()
        assert st_tamper["clock_tampering_detected"] is True
        assert st_tamper["remaining_sec"] == 119.0
        assert any(e["subject"] == "clock_tampering_detected" for e in store.get_unsynced_events())

        # Còn <= 1 phút -> chỉ phát cảnh báo 1 phút (không phát giả 10p/5p)
        mono[0] = 541.0
        wall[0] = t_start - timedelta(hours=3) + timedelta(seconds=60)
        enforcer.tick()
        warns = [n["minutes_remaining"] for n in notifs if n["type"] == "quota_warning"]
        assert warns == [1]

        # Dùng hết 3 phút -> bắt đầu ân hạn 60s -> khóa đúng hạn tại 660s
        mono[0] = 600.0
        wall[0] = t_start - timedelta(hours=3) + timedelta(seconds=119)
        enforcer.tick()
        assert enforcer.get_status()["in_grace_period"] is True and len(locks) == 0

        mono[0] = 660.0
        wall[0] = t_start - timedelta(hours=3) + timedelta(seconds=179)
        st_lock = enforcer.tick()
        assert st_lock["locked"] is True and st_lock["nt6_os_emergency_preserved"] is True
        assert len(locks) == 1

        # Ngân sách nhóm ứng dụng
        enforcer.record_app_group_usage(["code.exe"], 7200.0)
        enforcer.record_app_group_usage(["game.exe"], 45 * 60.0)
        exceeded = enforcer.get_exceeded_app_groups()
        assert "study" not in exceeded and "games" in exceeded

        # Lịch 7x48 ngoài khung giờ khóa <= 5s
        enforcer.trigger_unlock()
        enforcer.sync_server_time(
            datetime(2026, 12, 28, 0, 10, 0).astimezone().astimezone(timezone.utc)
        )
        assert enforcer.tick()["lock_source"] == "schedule"
    finally:
        store.close()


def test_n4_f2_app_controller_renamed_notepad_sha256_terminate_nt2_and_nt4(
    tmp_path: Path,
) -> None:
    """[N4.1–N4.2] Đổi tên notepad.exe -> game.exe vẫn nhận diện SHA-256, kết thúc PID & báo NT4."""
    notepad_src = Path(r"C:\Windows\System32\notepad.exe")
    renamed_notepad = tmp_path / "game_notepad.exe"
    shutil.copy2(notepad_src, renamed_notepad)
    sha_notepad = compute_file_sha256(notepad_src)
    assert sha_notepad == compute_file_sha256(renamed_notepad)

    rules = default_policy_rules()
    rules["rule_author"] = "Phụ huynh"
    rules["app_rules"]["blocked_apps"] = [
        {"name": "notepad.exe", "sha256": sha_notepad, "reason": "Không chơi trong giờ học."}
    ]
    ctrl_np = AppController(policy_rules=rules)
    dec = ctrl_np.inspect_process("game.exe", exe_path=renamed_notepad, pid=999999)
    assert not dec.allowed and dec.matched_by == "sha256"
    assert ctrl_np.inspect_process("explorer.exe", pid=100).allowed is True
    assert ctrl_np.inspect_process("python.exe", pid=os.getpid()).allowed is True

    # Kết thúc thật tiến trình con (dùng cmd.exe đổi tên game.exe vì Win11 notepad là Store stub)
    cmd_src = Path(r"C:\Windows\System32\cmd.exe")
    renamed_cmd = tmp_path / "game.exe"
    shutil.copy2(cmd_src, renamed_cmd)
    sha_cmd = compute_file_sha256(cmd_src)

    store = LocalStore(tmp_path / "app.db")
    notifs: list[dict] = []
    rules_cmd = default_policy_rules()
    rules_cmd["rule_author"] = "Mẹ Lan"
    rules_cmd["app_rules"]["blocked_apps"] = [
        {"name": "cmd.exe", "sha256": sha_cmd, "reason": "Ứng dụng bị chặn thử nghiệm."}
    ]
    ctrl_cmd = AppController(policy_rules=rules_cmd, store=store, on_notification=notifs.append)
    proc = subprocess.Popen(
        [str(renamed_cmd), "/k"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.25)
        assert proc.poll() is None
        res = ctrl_cmd.enforce_once()
        matched = [b for b in res["blocked"] if b["pid"] == proc.pid]
        assert len(matched) == 1 and matched[0]["matched_by"] == "sha256" and matched[0]["terminated"]
        assert proc.wait(timeout=3.0) is not None
        assert any(e["type"] == "blocked_app" and e["subject"] == "game.exe" for e in store.get_unsynced_events())
        assert any(n["type"] == "blocked_app" and n["rule_author"] == "Mẹ Lan" for n in notifs)
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
        store.close()


def test_n5_f2_dns_proxy_safesearch_60_domains_zero_fp_doh_nt6_nt2_and_nt4(
    tmp_path: Path,
) -> None:
    """[N5.1–N5.3] 60 miền kiểm thử (>=95% chặn, 0 FP giáo dục), DoH, SafeSearch, NT6/NT2/NT4."""
    test_domains = json.loads((REPO_ROOT / "data" / "test_domains.json").read_text(encoding="utf-8"))

    def mock_upstream(raw: bytes) -> bytes:
        req = DNSRecord.parse(raw)
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
        return rep.pack()

    store = LocalStore(tmp_path / "dns.db")
    notifs: list[dict] = []
    rules = default_policy_rules("6-11")
    rules["rule_author"] = "Ba Minh"
    rules["domain_rules"]["blocked_categories"].append("games")
    rules["domain_rules"]["blocked_domains"] = ["tongdai111.vn"]  # NT6 phải bất biến

    engine = DomainPolicyEngine(policy_rules=rules)
    proxy = LocalDNSProxyServer(
        engine,
        host="127.0.0.1",
        port=0,
        upstream_resolver=mock_upstream,
        store=store,
        policy_id=7,
        on_notification=notifs.append,
    )
    proxy.start()
    try:
        port = proxy.bound_port

        # 0 dương tính giả trên 20 tên miền giáo dục
        edu_fp = [
            d for d in test_domains["education"]
            if str(_udp_dns_query(port, d).rr[0].rdata) == "0.0.0.0"
        ]
        assert edu_fp == []

        # NT6 bất biến dù cố đưa tongdai111.vn vào blocked_domains
        assert str(_udp_dns_query(port, "tongdai111.vn").rr[0].rdata) == "93.184.216.34"

        # Chặn >= 95% bộ miền cần chặn (social 8 + games 7 + doh 5 + simulated_blocked 10 = 30)
        block_targets = (
            test_domains["social"]
            + test_domains["online_games"]
            + test_domains["doh_endpoints"]
            + test_domains["simulated_blocked"]
        )
        blocked_count = sum(
            1 for d in block_targets if str(_udp_dns_query(port, d).rr[0].rdata) == "0.0.0.0"
        )
        assert blocked_count / len(block_targets) >= 0.95

        # Subdomain & NT2 second-level domain logging + NT4 notification
        assert str(_udp_dns_query(port, "m.facebook.com").rr[0].rdata) == "0.0.0.0"
        assert str(_udp_dns_query(port, "lms.hcmus.edu.vn").rr[0].rdata) == "93.184.216.34"

        # SafeSearch CNAME + HTTPS RR (type 65) NOERROR rỗng
        for domain, target in (
            ("www.google.com", "forcesafesearch.google.com."),
            ("www.bing.com", "strict.bing.com."),
            ("duckduckgo.com", "safe.duckduckgo.com."),
            ("www.youtube.com", "restrict.youtube.com."),
        ):
            rep = _udp_dns_query(port, domain, "A")
            cnames = [str(rr.rdata).lower() for rr in rep.rr if rr.rtype == QTYPE.CNAME]
            assert target in cnames
            rep65 = _udp_dns_query(port, domain, 65)
            assert rep65.header.rcode == RCODE.NOERROR and len(rep65.rr) == 0

        evts = store.get_unsynced_events()
        assert all("lms." not in e["subject"] and "m.facebook" not in e["subject"] for e in evts)
        assert any(n["type"] == "blocked_domain" and n["rule_author"] == "Ba Minh" for n in notifs)
    finally:
        proxy.stop()
        store.close()


def test_n6_ipc_bearer_auth_f5_anti_stealth_service_stop_and_install_dry_run(
    tmp_path: Path,
) -> None:
    """[N6.1–N6.2] Service dry-run, IPC Bearer 127.0.0.1 và cơ chế chống ẩn F5."""
    assert _HAS_PYWIN32_SERVICE is True
    plan = build_install_plan()
    assert plan["account"] == "LocalSystem" and plan["failure_actions_on_non_crash"] is False

    with pytest.raises(ValueError):
        LocalIPCServer(None, "x" * 32, host="0.0.0.0", port=18765)

    # F5: tray_visible=False -> Service chủ động dừng sạch
    p1 = _free_port()
    cfg1 = AgentConfig.from_env(
        env_file=None,
        environ={"KIDGUARD_AGENT_DATA_DIR": str(tmp_path / "rt1"), "OGK_IPC_PORT": str(p1)},
    )
    rt1 = OGKAgentRuntime(
        config=cfg1,
        enable_dns=False,
        enable_ws=False,
        enable_ipc=True,
        enforce_f5=True,
        enforce_tick_sec=0.05,
    )
    rt1.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{p1}", trust_env=False, timeout=3.0) as cli:
            assert cli.get("/ipc/status").status_code == 401
            hdr = {"Authorization": f"Bearer {rt1.ipc_token}"}
            assert cli.get("/ipc/status", headers=hdr).status_code == 200
            assert cli.get("/ipc/report?days=7", headers=hdr).status_code == 200
            assert cli.post(
                "/ipc/tray-heartbeat",
                json={"tray_visible": False, "pid": 1111},
                headers=hdr,
            ).json()["ok"] is False
        deadline = time.monotonic() + 2.0
        while rt1.is_running and time.monotonic() < deadline:
            time.sleep(0.05)
        assert rt1.is_running is False and rt1.stop_reason == "tray_ui_not_visible"
    finally:
        rt1.stop()

    # F5: mất heartbeat quá hạn -> Service chủ động dừng sạch
    p2 = _free_port()
    cfg2 = AgentConfig.from_env(
        env_file=None,
        environ={"KIDGUARD_AGENT_DATA_DIR": str(tmp_path / "rt2"), "OGK_IPC_PORT": str(p2)},
    )
    rt2 = OGKAgentRuntime(
        config=cfg2,
        enable_dns=False,
        enable_ws=False,
        enable_ipc=True,
        enforce_f5=True,
        tray_heartbeat_timeout_sec=0.25,
        enforce_tick_sec=0.05,
    )
    rt2.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{p2}", trust_env=False, timeout=3.0) as cli:
            hdr = {"Authorization": f"Bearer {rt2.ipc_token}"}
            assert cli.post(
                "/ipc/tray-heartbeat", json={"tray_visible": True, "pid": 2222}, headers=hdr
            ).status_code == 200
        deadline = time.monotonic() + 2.0
        while rt2.is_running and time.monotonic() < deadline:
            time.sleep(0.05)
        assert rt2.is_running is False and rt2.stop_reason == "tray_ui_heartbeat_timeout"
    finally:
        rt2.stop()


def test_n3_lock_persistence_relock_and_tray_session1_enforcement(
    tmp_path: Path,
) -> None:
    """[N3/F1] Khóa lặp lại khi bấm Khóa ngay, tự khóa lại nếu mở khóa sớm, và Tray UI Session 1."""
    from agent.tray.ipc_client import IPCClient, TrayController

    store = LocalStore(tmp_path / "relock.db")
    try:
        mono = [100.0]
        wall = [datetime(2026, 12, 29, 10, 0, 0).astimezone()]
        sess_locked = [False]
        locks: list[float] = []

        enforcer = TimeEnforcer(
            store=store,
            policy_rules=default_policy_rules("6-11"),
            lock_fn=lambda: locks.append(mono[0]),
            idle_fn=lambda: 0.0,
            session_locked_fn=lambda: sess_locked[0],
            monotonic_fn=lambda: mono[0],
            local_now_fn=lambda: wall[0],
            relock_cooldown_sec=3.0,
        )

        # Bấm khóa lần 1 và lần 2 liên tiếp đều phải gọi lock_fn (force_lock=True)
        enforcer.trigger_manual_lock()
        assert len(locks) == 1
        enforcer.trigger_manual_lock()
        assert len(locks) == 2

        # Đã khóa Windows -> tick() không gọi khóa lặp
        sess_locked[0] = True
        mono[0] = 110.0
        enforcer.tick()
        assert len(locks) == 2

        # Phiên Windows bị mở khóa sớm khi vẫn đang manual lock: đã quá cooldown từ lần khóa 100s -> khóa lại ngay
        sess_locked[0] = False
        mono[0] = 111.0
        enforcer.tick()
        assert len(locks) == 3

        # Trong cooldown (112 - 111 < 3s) -> không gọi lặp; quá cooldown (115 - 111 >= 3s) -> khóa lại
        mono[0] = 112.0
        enforcer.tick()
        assert len(locks) == 3
        mono[0] = 115.0
        enforcer.tick()
        assert len(locks) == 4

        # Phụ huynh mở khóa -> không còn tự khóa lại
        enforcer.trigger_unlock()
        mono[0] = 125.0
        enforcer.tick()
        assert len(locks) == 4
    finally:
        store.close()

    # Tray UI (Session 1) nhận trạng thái locked qua IPC và tự khóa / khóa lại cho tới khi unlock
    port = _free_port()
    cfg = AgentConfig.from_env(
        env_file=None,
        environ={"KIDGUARD_AGENT_DATA_DIR": str(tmp_path / "tray_lock"), "OGK_IPC_PORT": str(port)},
    )
    rt = OGKAgentRuntime(
        config=cfg,
        enable_dns=False,
        enable_ws=False,
        enable_ipc=True,
        enforce_f5=False,
        enforce_tick_sec=0.05,
    )
    rt.time_enforcer._lock_fn = lambda: None
    rt.start()
    try:
        tray_locks: list[int] = []
        tray_sess_locked = [False]
        with IPCClient(
            host="127.0.0.1",
            port=port,
            token_path=rt.ipc_token_path,
        ) as ipc:
            ctrl = TrayController(
                ipc,
                heartbeat_interval_sec=0.5,
                poll_interval_sec=0.1,
                request_poll_interval_sec=60.0,
                session_locked_fn=lambda: tray_sess_locked[0],
                lock_workstation_fn=lambda: tray_locks.append(1),
                lock_retry_interval_sec=0.2,
            )
            rt.handle_command("lock_now", {})
            res1 = ctrl.poll_once()
            assert res1["lock_enforced"] is True and len(tray_locks) == 1

            # Khi Windows đã khóa -> không gọi lặp
            tray_sess_locked[0] = True
            time.sleep(0.25)
            res2 = ctrl.poll_once()
            assert res2["lock_enforced"] is False and len(tray_locks) == 1

            # Mở khóa sớm khi Service vẫn locked -> quá cooldown sẽ khóa lại
            tray_sess_locked[0] = False
            time.sleep(0.25)
            res3 = ctrl.poll_once()
            assert res3["lock_enforced"] is True and len(tray_locks) == 2

            # Phụ huynh gửi unlock -> dừng khóa lại
            rt.handle_command("unlock", {})
            time.sleep(0.25)
            res4 = ctrl.poll_once()
            assert res4["lock_enforced"] is False and len(tray_locks) == 2
    finally:
        rt.stop()
