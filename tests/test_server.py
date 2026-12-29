"""Bộ kiểm thử tự động toàn diện cho OGK-Server (Giai đoạn 1: K1–K5)."""

from __future__ import annotations

import copy
import hashlib
import json
import secrets
import ssl
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import sessionmaker

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from scripts.generate_certs import generate_lab_certs
from server.config import clear_settings_cache
from server.database import create_db_engine, get_db, get_journal_mode, init_db, purge_expired_data, seed_domain_categories
from server.main import create_app
from server.models import (
    AuditLog,
    Child,
    ChildRequest,
    Command,
    Device,
    EnrollmentCode,
    Event,
    Policy,
    User,
    UserSession,
)
from server.security import (
    IPRateLimiter,
    SESSION_COOKIE_NAME,
    SecurityConfigError,
    decrypt_field,
    decrypt_json_field,
    encrypt_field,
    encrypt_json_field,
    enforce_ip_rate_limit,
    generate_aes_gcm_key_b64,
    get_authorized_child,
    get_authorized_device,
    get_authorized_policy,
    get_authorized_request,
    hash_password,
    ip_rate_limiter,
    list_authorized_children,
    scope_child_owned_query,
    verify_policy_signature,
)
from shared.constants import DOMAIN_CATEGORIES, NT6_EXEMPT_DOMAINS, make_default_weekly_schedule


@pytest.fixture()
def server_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Môi trường cô lập với khóa bảo mật tạm và CSDL SQLite WAL tạm."""
    monkeypatch.setenv("AES_GCM_KEY_B64", generate_aes_gcm_key_b64())
    monkeypatch.setenv("POLICY_HMAC_SECRET", secrets.token_hex(32))
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("SESSION_SECRET_KEY", secrets.token_hex(32))
    clear_settings_cache()
    ip_rate_limiter.reset()

    db_file = tmp_path / "test_kidguard.db"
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
        "tmp_path": tmp_path,
    }

    eng.dispose()
    clear_settings_cache()
    ip_rate_limiter.reset()


def _register_parent(app, email: str, full_name: str = "Phu Huynh", password: str = "ParentPass@2026"):
    client = TestClient(app, base_url="https://testserver")
    resp = client.post(
        "/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return client, {"X-CSRF-Token": data["csrf_token"]}, data


def _enroll_new_device(app, parent_client: TestClient, headers: dict, child_id: int, fp: str = "win11-fp-01"):
    code_resp = parent_client.post("/enroll/code", json={"child_id": child_id}, headers=headers)
    assert code_resp.status_code == 201, code_resp.text
    code = code_resp.json()["code"]
    agent = TestClient(app, base_url="https://testserver")
    en = agent.post(
        "/enroll",
        json={"code": code, "device_fingerprint": fp, "device_name": "PC Hoc Tap"},
    )
    assert en.status_code == 201, en.text
    data = en.json()
    return agent, {"Authorization": f"Bearer {data['access_token']}"}, data, code


def test_tls_cert_generation_and_pinning(tmp_path: Path):
    out = tmp_path / "certs"
    meta1 = generate_lab_certs(out_dir=out, extra_ips=["192.168.1.10"], force=True)
    meta2 = generate_lab_certs(out_dir=out, force=False)
    assert meta1["server_cert_sha256"] == meta2["server_cert_sha256"]

    srv_cert = x509.load_pem_x509_certificate((out / "server.crt").read_bytes())
    der_sha = hashlib.sha256(srv_cert.public_bytes(serialization.Encoding.DER)).hexdigest().lower()
    assert len(der_sha) == 64 and der_sha == meta1["server_cert_sha256"]
    assert "localhost" in meta1["san_dns"]
    assert "127.0.0.1" in meta1["san_ips"] and "192.168.1.10" in meta1["san_ips"]

    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sctx.load_cert_chain(str(out / "server.crt"), str(out / "server.key"))
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.minimum_version = ssl.TLSVersion.TLSv1_2
    cctx.load_verify_locations(str(out / "ca.crt"))


def test_sqlite_wal_mode_and_90_day_retention(server_env):
    eng = server_env["engine"]
    Session = server_env["session_factory"]
    assert get_journal_mode(eng) == "wal"
    with eng.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys;")).scalar() == 1

    now = datetime.now(timezone.utc)
    old = now - timedelta(days=95)
    fresh = now - timedelta(days=5)
    with Session() as db:
        u = User(email="ret@example.com", full_name="R", password_hash="h", role="parent")
        db.add(u)
        db.flush()
        c = Child(parent_id=u.id, name="An")
        db.add(c)
        db.flush()
        d = Device(child_id=c.id, name="PC", device_fingerprint="fp-r", secret_hash="s")
        db.add(d)
        db.flush()
        p = Policy(child_id=c.id, version=1, rules_json="{}", hmac_signature="sig")
        db.add(p)
        db.flush()
        db.add_all([
            Event(idempotency_key="ret-old", ts=old, created_at=old, device_id=d.id, child_id=c.id, type="domain_query", subject="example.com", duration_sec=5, policy_id=p.id),
            Event(idempotency_key="ret-new", ts=fresh, created_at=fresh, device_id=d.id, child_id=c.id, type="domain_query", subject="example.com", duration_sec=5, policy_id=p.id),
            AuditLog(actor_user_id=u.id, actor_email=u.email, child_id=c.id, action="a", target_type="policy", created_at=old),
            AuditLog(actor_user_id=u.id, actor_email=u.email, child_id=c.id, action="b", target_type="policy", created_at=fresh),
            ChildRequest(child_id=c.id, device_id=d.id, request_type="extra_time", status="approved", created_at=old),
            ChildRequest(child_id=c.id, device_id=d.id, request_type="extra_time", status="pending", created_at=old),
            Command(device_id=d.id, child_id=c.id, command_type="lock_now", created_at=old),
            EnrollmentCode(code="RETOLD12", parent_id=u.id, child_id=c.id, expires_at=now - timedelta(days=2)),
            UserSession(session_token_hash="ret-exp", user_id=u.id, csrf_token="c", expires_at=now - timedelta(hours=1)),
        ])
        db.commit()

        deleted = purge_expired_data(db, retention_days=90, now=now)
        assert deleted == {
            "events": 1,
            "audit_logs": 1,
            "requests": 1,
            "commands": 1,
            "enrollment_codes": 1,
            "sessions": 1,
        }
        assert db.query(Event).count() == 1
        assert db.query(ChildRequest).count() == 1  # pending request kept


def test_aes_gcm_encryption_and_no_hardcoded_key(monkeypatch: pytest.MonkeyPatch):
    for bad in ("", "REPLACE_WITH_BASE64_32_BYTES_KEY"):
        monkeypatch.setenv("AES_GCM_KEY_B64", bad)
        clear_settings_cache()
        with pytest.raises(SecurityConfigError):
            encrypt_field("sensitive")

    monkeypatch.setenv("AES_GCM_KEY_B64", generate_aes_gcm_key_b64())
    clear_settings_cache()

    ct1 = encrypt_field("Ghi chú tiếng Việt", aad=b"child:1")
    ct2 = encrypt_field("Ghi chú tiếng Việt", aad=b"child:1")
    assert ct1 != ct2
    assert decrypt_field(ct1, aad=b"child:1") == "Ghi chú tiếng Việt"

    with pytest.raises(ValueError):
        decrypt_field(ct1, aad=b"child:2")
    tampered = ct1[:-2] + ("AA" if not ct1.endswith("AA") else "BB")
    with pytest.raises(ValueError):
        decrypt_field(tampered, aad=b"child:1")

    meta = {"os": "Windows 11", "note": "Máy học tập"}
    assert decrypt_json_field(encrypt_json_field(meta, aad=b"d:1"), aad=b"d:1") == meta


def test_auth_argon2id_password_policy_lockout_and_cookies(server_env):
    app = server_env["app"]
    c = TestClient(app, base_url="https://testserver")

    assert c.post("/auth/register", json={"email": "s@example.com", "password": "short"}).status_code == 422

    r_reg = c.post("/auth/register", json={"email": "p1@example.com", "password": "ParentPass@2026", "full_name": "P1"})
    assert r_reg.status_code == 201
    csrf = r_reg.json()["csrf_token"]

    sess_hdr = next(h for h in r_reg.headers.get_list("set-cookie") if h.startswith(f"{SESSION_COOKIE_NAME}="))
    low = sess_hdr.lower()
    assert "httponly" in low and "secure" in low and "samesite=lax" in low and "max-age=43200" in low

    with server_env["session_factory"]() as db:
        u = db.execute(select(User).where(User.email == "p1@example.com")).scalar_one()
        assert u.password_hash.startswith("$argon2id$")

    old_cookie = c.cookies.get(SESSION_COOKIE_NAME)
    assert c.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.get("/auth/me").status_code == 401

    replay = TestClient(app, base_url="https://testserver")
    replay.cookies.set(SESSION_COOKIE_NAME, old_cookie)
    assert replay.get("/auth/me").status_code == 401

    for _ in range(4):
        assert c.post("/auth/login", json={"email": "p1@example.com", "password": "WrongPassword!"}).status_code == 401
    r_lock = c.post("/auth/login", json={"email": "p1@example.com", "password": "WrongPassword!"})
    assert r_lock.status_code == 423
    assert "retry-after" in {k.lower() for k in r_lock.headers}


def test_csrf_protection_on_all_write_methods(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "csrf@example.com")
    child_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]

    # Missing or invalid CSRF blocked on POST/PUT/DELETE
    assert pa.post("/auth/children", json={"name": "Binh"}).status_code == 403
    assert pa.post("/auth/children", json={"name": "Binh"}, headers={"X-CSRF-Token": "bad"}).status_code == 403
    assert pa.put(f"/policy/children/{child_id}", json={"rules": {"weekly_schedule": make_default_weekly_schedule()}}).status_code == 403
    assert pa.delete(f"/children/{child_id}/data").status_code == 403

    # Valid CSRF succeeds
    assert pa.put(f"/policy/children/{child_id}", json={"rules": {"weekly_schedule": make_default_weekly_schedule()}}, headers=h_a).status_code == 200


def test_ip_rate_limiter_enforces_429():
    lim = IPRateLimiter()
    for i in range(5):
        enforce_ip_rate_limit("10.0.0.1", scope="login", limit=5, window_sec=60.0, limiter=lim, now=10.0 + i)
    with pytest.raises(HTTPException) as exc_info:
        enforce_ip_rate_limit("10.0.0.1", scope="login", limit=5, window_sec=60.0, limiter=lim, now=15.0)
    assert exc_info.value.status_code == 429 and "Retry-After" in exc_info.value.headers

    # Independent IP & recovery after window
    enforce_ip_rate_limit("10.0.0.2", scope="login", limit=5, window_sec=60.0, limiter=lim, now=15.0)
    enforce_ip_rate_limit("10.0.0.1", scope="login", limit=5, window_sec=60.0, limiter=lim, now=71.0)


def test_rbac_3_roles_and_sql_anti_idor(server_env):
    Session = server_env["session_factory"]
    pw_hash = hash_password("SecurePass@2026")
    with Session() as db:
        pa = User(email="pa_idor@example.com", full_name="PA", password_hash=pw_hash, role="parent")
        pb = User(email="pb_idor@example.com", full_name="PB", password_hash=pw_hash, role="parent")
        cv = User(email="cv_idor@example.com", full_name="CV", password_hash=pw_hash, role="child-view")
        adm = User(email="adm_idor@example.com", full_name="ADM", password_hash=pw_hash, role="admin")
        db.add_all([pa, pb, cv, adm])
        db.flush()

        ca = Child(parent_id=pa.id, child_user_id=cv.id, name="Be A")
        cb = Child(parent_id=pb.id, name="Be B")
        db.add_all([ca, cb])
        db.flush()

        da = Device(child_id=ca.id, name="PC A", device_fingerprint="fpa", secret_hash="sa")
        db_ = Device(child_id=cb.id, name="PC B", device_fingerprint="fpb", secret_hash="sb")
        pola = Policy(child_id=ca.id, version=1, rules_json="{}", hmac_signature="ha")
        polb = Policy(child_id=cb.id, version=1, rules_json="{}", hmac_signature="hb")
        reqa = ChildRequest(child_id=ca.id, request_type="extra_time")
        reqb = ChildRequest(child_id=cb.id, request_type="extra_time")
        auda = AuditLog(actor_user_id=pa.id, actor_email=pa.email, child_id=ca.id, action="x", target_type="policy")
        audb = AuditLog(actor_user_id=pb.id, actor_email=pb.email, child_id=cb.id, action="x", target_type="policy")
        db.add_all([da, db_, pola, polb, reqa, reqb, auda, audb])
        db.commit()

        assert [c.id for c in list_authorized_children(db, pa)] == [ca.id]
        assert get_authorized_child(db, pa, ca.id, write=True).id == ca.id
        assert get_authorized_device(db, pa, da.id, write=True).id == da.id
        assert get_authorized_policy(db, pa, pola.id, write=True).id == pola.id
        assert get_authorized_request(db, pa, reqa.id, write=True).id == reqa.id

        # Anti-IDOR blocks
        for fn, args in [
            (get_authorized_child, (db, pa, cb.id, False)),
            (get_authorized_device, (db, pa, db_.id, False)),
            (get_authorized_policy, (db, pa, polb.id, True)),
            (get_authorized_request, (db, pa, reqb.id, True)),
            (get_authorized_child, (db, cv, cb.id, False)),
            (get_authorized_child, (db, cv, ca.id, True)),
        ]:
            with pytest.raises(HTTPException) as exc_info:
                fn(*args)
            assert exc_info.value.status_code == 403

        # child-view reads own child & audit (NT5)
        assert get_authorized_child(db, cv, ca.id, write=False).id == ca.id
        assert [a.child_id for a in db.execute(scope_child_owned_query(select(AuditLog), AuditLog, cv)).scalars().all()] == [ca.id]

        # admin sees all and gets 404 on missing resource
        assert len(list_authorized_children(db, adm)) == 2
        with pytest.raises(HTTPException) as exc_info:
            get_authorized_child(db, adm, 99999)
        assert exc_info.value.status_code == 404


def test_enrollment_8_char_jwt_15m_refresh_rotation_and_revocation(server_env):
    app = server_env["app"]
    pa, h_a, reg_a = _register_parent(app, "enr@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]

    agent, h_dev, dev_data, code = _enroll_new_device(app, pa, h_a, ca_id)
    assert len(code) == 8
    assert dev_data["expires_in"] == 900  # 15 min
    dev_id = dev_data["device_id"]
    refresh_1 = dev_data["refresh_token"]

    # Code cannot be reused
    assert agent.post("/enroll", json={"code": code, "device_fingerprint": "fp-2"}).status_code == 400

    # Expired code rejected
    with server_env["session_factory"]() as db:
        db.add(EnrollmentCode(
            code="EXPRD123",
            parent_id=reg_a["user"]["id"],
            child_id=ca_id,
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            used=False,
        ))
        db.commit()
    assert agent.post("/enroll", json={"code": "EXPRD123", "device_fingerprint": "fp-3"}).status_code == 400

    # Access token valid; refresh rotates pair
    assert agent.get("/enroll/device-me", headers=h_dev).status_code == 200
    r_ref = agent.post("/enroll/refresh", json={"device_id": dev_id, "refresh_token": refresh_1})
    assert r_ref.status_code == 200
    new_tok = r_ref.json()["access_token"]
    refresh_2 = r_ref.json()["refresh_token"]
    assert refresh_2 != refresh_1
    assert agent.post("/enroll/refresh", json={"device_id": dev_id, "refresh_token": refresh_1}).status_code == 401

    # Revoke immediately invalidates access & refresh token
    assert pa.post(f"/enroll/devices/{dev_id}/revoke", headers=h_a).status_code == 200
    assert dev_id in pa.get("/enroll/revoked").json()["revoked_device_ids"]
    assert agent.get("/enroll/device-me", headers={"Authorization": f"Bearer {new_tok}"}).status_code == 401
    assert agent.post("/enroll/refresh", json={"device_id": dev_id, "refresh_token": refresh_2}).status_code == 401


def test_policy_crud_versioning_hmac_and_nt6_guard(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "pol@example.com", full_name="Me An")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    pa.post(f"/auth/children/{ca_id}/child-account", json={"email": "an_pol@example.com", "password": "ChildPass@2026"}, headers=h_a)
    cv = TestClient(app, base_url="https://testserver")
    cv.post("/auth/login", json={"email": "an_pol@example.com", "password": "ChildPass@2026"})

    agent, h_dev, _, _ = _enroll_new_device(app, pa, h_a, ca_id)
    p1 = agent.get("/policy", headers=h_dev).json()
    assert p1["version"] == 1
    assert verify_policy_signature(ca_id, p1["version"], p1["rules"], p1["hmac_signature"]) is True

    tampered = copy.deepcopy(p1["rules"])
    tampered["weekday_quota_minutes"] = 500
    assert verify_policy_signature(ca_id, p1["version"], tampered, p1["hmac_signature"]) is False

    # Update policy -> v2
    rules_v2 = copy.deepcopy(p1["rules"])
    rules_v2["weekday_quota_minutes"] = 3
    rules_v2["app_rules"]["blocked_apps"] = [{"name": "game.exe", "sha256": "a" * 64, "reason": "Khong choi"}]
    p2 = pa.put(f"/policy/children/{ca_id}", json={"rules": rules_v2}, headers=h_a).json()
    assert p2["version"] == 2
    assert verify_policy_signature(ca_id, p2["version"], p2["rules"], p2["hmac_signature"]) is True

    # Invalid schedule, NT6 domain, and full URL blocked (422)
    bad_sched = copy.deepcopy(rules_v2)
    bad_sched["weekly_schedule"] = bad_sched["weekly_schedule"][:6]
    assert pa.put(f"/policy/children/{ca_id}", json={"rules": bad_sched}, headers=h_a).status_code == 422

    bad_nt6 = copy.deepcopy(rules_v2)
    bad_nt6["domain_rules"]["blocked_domains"] = ["portal.hcmus.edu.vn"]
    assert pa.put(f"/policy/children/{ca_id}", json={"rules": bad_nt6}, headers=h_a).status_code == 422

    bad_url = copy.deepcopy(rules_v2)
    bad_url["domain_rules"]["blocked_domains"] = ["https://example.com/a"]
    assert pa.put(f"/policy/children/{ca_id}", json={"rules": bad_url}, headers=h_a).status_code == 422

    # Audit log visible to both parent and child-view (NT5)
    aud = cv.get(f"/audit/children/{ca_id}", params={"action": "policy.update"}).json()
    assert aud["total"] == 1
    assert aud["items"][0]["old_value"]["version"] == 1
    assert aud["items"][0]["new_value"]["version"] == 2

    # Reset (v3), delete old v1 ok, delete active v3 rejected
    p3 = pa.post(f"/policy/children/{ca_id}/reset", headers=h_a).json()
    assert p3["version"] == 3
    assert pa.delete(f"/policy/children/{ca_id}/versions/3", headers=h_a).status_code == 400
    assert pa.delete(f"/policy/children/{ca_id}/versions/1", headers=h_a).status_code == 200


def test_heartbeat_60s_policy_outdated_clock_skew_and_commands(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "hb@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    agent, h_dev, dev_data, _ = _enroll_new_device(app, pa, h_a, ca_id)
    dev_id = dev_data["device_id"]

    now = datetime.now(timezone.utc)
    hb1 = agent.post(
        "/heartbeat",
        json={"status": "active", "policy_version": 0, "client_time": (now - timedelta(hours=3)).isoformat()},
        headers=h_dev,
    ).json()
    assert hb1["policy_outdated"] is True
    assert hb1["latest_policy_version"] == 1
    assert hb1["heartbeat_interval_sec"] == 60
    assert hb1["clock_skew_sec"] < -10000

    with server_env["session_factory"]() as db:
        db.add(Command(device_id=dev_id, child_id=ca_id, command_type="add_15m", payload_json=json.dumps({"minutes": 15}), status="pending"))
        db.commit()

    hb2 = agent.post("/heartbeat", json={"status": "active", "policy_version": 1}, headers=h_dev).json()
    assert hb2["policy_outdated"] is False and len(hb2["pending_commands"]) == 1
    hb3 = agent.post("/heartbeat", json={"status": "active", "policy_version": 1}, headers=h_dev).json()
    assert len(hb3["pending_commands"]) == 0


def test_events_7_fields_nt2_and_idempotency_dedup(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "ev@example.com")
    pb, h_b, _ = _register_parent(app, "ev_b@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    cb_id = pb.post("/auth/children", json={"name": "Binh"}, headers=h_b).json()["id"]
    agent, h_dev, _, _ = _enroll_new_device(app, pa, h_a, ca_id)

    ts = datetime.now(timezone.utc).isoformat()
    for bad in (
        {"idempotency_key": "bad-01", "ts": ts, "type": "domain_query", "subject": "https://example.com/a?x=1"},
        {"idempotency_key": "bad-02", "ts": ts, "type": "app_start", "subject": r"C:\Windows\notepad.exe"},
        {"idempotency_key": "bad-03", "ts": ts, "type": "app_start", "subject": "Tab Title - Chrome"},
        {"idempotency_key": "bad-04", "ts": ts, "type": "keystroke_log", "subject": "secret"},
    ):
        assert agent.post("/events", json={"events": [bad]}, headers=h_dev).status_code == 422

    # Spoofed child_id -> 403
    assert agent.post(
        "/events",
        json={"events": [{"idempotency_key": "spoof-1", "ts": ts, "child_id": cb_id, "type": "domain_query", "subject": "example.com"}]},
        headers=h_dev,
    ).status_code == 403

    batch = [
        {"idempotency_key": "ev-001", "ts": ts, "type": "domain_query", "subject": "portal.hcmus.edu.vn", "duration_sec": 30},
        {"idempotency_key": "ev-002", "ts": ts, "type": "domain_query", "subject": "www.khanacademy.org", "duration_sec": 120},
        {"idempotency_key": "ev-001", "ts": ts, "type": "domain_query", "subject": "portal.hcmus.edu.vn", "duration_sec": 30},
    ]
    assert agent.post("/events", json={"events": batch}, headers=h_dev).json() == {
        "accepted": 2,
        "duplicates_skipped": 1,
        "total_received": 3,
    }
    assert agent.post("/events", json={"events": batch}, headers=h_dev).json() == {
        "accepted": 0,
        "duplicates_skipped": 3,
        "total_received": 3,
    }

    listed = pa.get(f"/events?child_id={ca_id}").json()
    assert listed["total"] == 2
    assert {item["subject"] for item in listed["items"]} == {"hcmus.edu.vn", "khanacademy.org"}


def test_wipe_child_data_server_and_agent_offline_queue(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "wipe@example.com")
    pb, h_b, _ = _register_parent(app, "wipe_b@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An", "notes": "rieng tu"}, headers=h_a).json()["id"]
    agent, h_dev, _, _ = _enroll_new_device(app, pa, h_a, ca_id)

    ts = datetime.now(timezone.utc).isoformat()
    agent.post("/events", json={"events": [{"idempotency_key": "wipe-1", "ts": ts, "type": "app_stop", "subject": "code.exe", "duration_sec": 60}]}, headers=h_dev)

    assert pb.delete(f"/children/{ca_id}/data", headers=h_b).status_code == 403
    assert pa.delete(f"/children/{ca_id}/data").status_code == 403

    rw = pa.delete(f"/children/{ca_id}/data", headers=h_a)
    assert rw.status_code == 200 and rw.json()["deleted_events"] == 1 and rw.json()["queued_wipe_commands"] == 1
    assert pa.get(f"/events?child_id={ca_id}").json()["total"] == 0

    hb = agent.post("/heartbeat", json={"status": "online", "policy_version": 1}, headers=h_dev).json()
    assert any(cmd["command_type"] == "wipe_local_data" for cmd in hb["pending_commands"])


def test_websocket_urgent_commands_latency_and_ack(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "ws@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    agent, _, dev_data, _ = _enroll_new_device(app, pa, h_a, ca_id)
    dev_id, dev_tok = dev_data["device_id"], dev_data["access_token"]

    with pytest.raises(Exception):
        with agent.websocket_connect(f"/ws/agent/{dev_id}?token=invalid"):
            pass

    with pytest.raises(Exception):
        with agent.websocket_connect(f"/ws/agent/wrong-id?token={dev_tok}"):
            pass

    with agent.websocket_connect(f"/ws/agent/{dev_id}?token={dev_tok}") as ws:
        assert ws.receive_json()["type"] == "connected"
        ws.send_json({"type": "ping"})
        assert ws.receive_json()["type"] == "pong"

        t0 = time.monotonic()
        rc = pa.post("/commands", json={"device_id": dev_id, "command_type": "lock_now"}, headers=h_a)
        assert rc.status_code == 201 and rc.json()["delivered_realtime"] is True
        cmd_id = rc.json()["id"]

        frame = ws.receive_json()
        assert (time.monotonic() - t0) < 5.0
        assert frame["command_type"] == "lock_now" and frame["command_id"] == cmd_id

        ws.send_json({"type": "command_ack", "command_id": cmd_id, "status": "executed"})
        ws.send_json({"type": "ping"})
        assert ws.receive_json()["type"] == "pong"

        cmds = pa.get(f"/commands?child_id={ca_id}").json()
        assert any(c["id"] == cmd_id and c["status"] == "executed" for c in cmds["items"])

        # Realtime wipe command
        assert pa.delete(f"/children/{ca_id}/data", headers=h_a).status_code == 200
        assert ws.receive_json()["command_type"] == "wipe_local_data"


def test_child_requests_nt3_and_parent_review(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "req@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    agent, h_dev, dev_data, _ = _enroll_new_device(app, pa, h_a, ca_id)
    dev_id, dev_tok = dev_data["device_id"], dev_data["access_token"]

    with agent.websocket_connect(f"/ws/agent/{dev_id}?token={dev_tok}") as ws:
        ws.receive_json()  # connected
        # Seed blocked domain & blocked app to verify auto_allow removes them from blocklists
        cur_pol = pa.get(f"/policy/children/{ca_id}").json()
        seed_rules = dict(cur_pol["rules"])
        seed_rules["domain_rules"]["blocked_domains"] = ["example.com"]
        seed_rules["app_rules"]["blocked_apps"] = [{"name": "charmap.exe", "sha256": None, "reason": "Test"}]
        assert pa.put(f"/policy/children/{ca_id}", json={"rules": seed_rules, "note": "Seed block"}, headers=h_a).status_code == 200

        r1 = agent.post("/requests", json={"request_type": "extra_time", "requested_minutes": 15, "reason": "Bai tap"}, headers=h_dev).json()
        r2 = agent.post("/requests", json={"request_type": "false_positive", "subject": "www.math.example.com", "reason": "Hoc toan"}, headers=h_dev).json()
        r3 = agent.post("/requests", json={"request_type": "false_positive", "subject": "charmap.exe", "reason": "Can dung"}, headers=h_dev).json()
        assert r2["subject"] == "example.com"

        assert pa.post(f"/requests/{r1['id']}/review", json={"decision": "approved", "parent_note": "OK", "grant_minutes": 15}, headers=h_a).status_code == 200
        cmd_frame = ws.receive_json()
        assert cmd_frame["command_type"] == "add_15m" and cmd_frame["payload"]["minutes"] == 15

        assert pa.post(f"/requests/{r2['id']}/review", json={"decision": "approved", "parent_note": "Mo chan web", "auto_allow": True}, headers=h_a).status_code == 200
        assert pa.post(f"/requests/{r3['id']}/review", json={"decision": "approved", "parent_note": "Mo chan app", "auto_allow": True}, headers=h_a).status_code == 200
        pol = agent.get("/policy", headers=h_dev).json()
        assert "example.com" in pol["rules"]["domain_rules"]["allowed_domains"]
        assert "example.com" not in pol["rules"]["domain_rules"]["blocked_domains"]
        assert not any(it.get("name", "").lower() == "charmap.exe" for it in pol["rules"]["app_rules"]["blocked_apps"])
        assert any(it.get("name", "").lower() == "charmap.exe" for it in pol["rules"]["app_rules"]["allowed_apps"])

        dev_reqs = agent.get("/requests/device", headers=h_dev).json()
        assert dev_reqs["total"] == 3 and all(r["status"] == "approved" for r in dev_reqs["items"])


def test_reports_f3_nt5_consistency(server_env):
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "rep@example.com")
    pb, _, _ = _register_parent(app, "rep_b@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    pa.post(f"/auth/children/{ca_id}/child-account", json={"email": "an_rep@example.com", "password": "ChildPass@2026"}, headers=h_a)
    cv = TestClient(app, base_url="https://testserver")
    cv.post("/auth/login", json={"email": "an_rep@example.com", "password": "ChildPass@2026"})

    agent, h_dev, _, _ = _enroll_new_device(app, pa, h_a, ca_id)
    now = datetime.now(timezone.utc)
    batch = [
        {"idempotency_key": "rp-1", "ts": now.isoformat(), "type": "app_stop", "subject": "code.exe", "duration_sec": 1800},
        {"idempotency_key": "rp-2", "ts": (now - timedelta(days=1)).isoformat(), "type": "app_stop", "subject": "chrome.exe", "duration_sec": 600},
        {"idempotency_key": "rp-3", "ts": now.isoformat(), "type": "domain_query", "subject": "khanacademy.org", "duration_sec": 300},
        {"idempotency_key": "rp-4", "ts": now.isoformat(), "type": "blocked_app", "subject": "game.exe", "duration_sec": 0},
        {"idempotency_key": "rp-5", "ts": now.isoformat(), "type": "blocked_domain", "subject": "sim-block-01.example", "duration_sec": 0},
    ]
    assert agent.post("/events", json={"events": batch}, headers=h_dev).json()["accepted"] == 5

    rep_p = pa.get(f"/reports/children/{ca_id}?days=7").json()
    rep_cv = cv.get(f"/reports/children/{ca_id}?days=7").json()
    rep_dev = agent.get("/reports/device?days=7", headers=h_dev).json()
    assert pb.get(f"/reports/children/{ca_id}?days=7").status_code == 403

    for rep in (rep_p, rep_cv, rep_dev):
        assert rep["today_usage_sec"] == 1800
        assert len(rep["daily_usage"]) == 7
        assert rep["top_apps"][0]["subject"] == "code.exe"
        assert rep["top_domains"][0]["subject"] == "khanacademy.org"
        assert rep["blocked_summary"]["total_blocked"] == 2


def test_domain_categories_dataset_and_appendix_safety(server_env):
    repo_root = Path(__file__).resolve().parent.parent
    cat_data = json.loads((repo_root / "data" / "domain_categories.json").read_text(encoding="utf-8"))
    test_data = json.loads((repo_root / "data" / "test_domains.json").read_text(encoding="utf-8"))

    domains = cat_data["domains"]
    names = [d["domain"] for d in domains]
    assert len(names) >= 200 and len(names) == len(set(names))
    assert set(Counter(d["category"] for d in domains)) == set(DOMAIN_CATEGORIES)
    assert set(NT6_EXEMPT_DOMAINS).issubset({d["domain"] for d in domains if d.get("is_nt6_exempt")})

    safe_suffixes = (".example", ".example.com", ".example.org", ".example.net")
    for d in domains:
        if d["category"] == "age_inappropriate":
            assert d["domain"].endswith(safe_suffixes)

    expected = {
        "education": 20,
        "entertainment_age_appropriate": 10,
        "social": 8,
        "online_games": 7,
        "doh_endpoints": 5,
        "simulated_blocked": 10,
    }
    all_test = []
    for k, cnt in expected.items():
        assert len(test_data[k]) == cnt
        all_test.extend(test_data[k])
    assert len(all_test) == 60 and len(set(all_test)) == 60
    assert set(all_test).issubset(set(names))

    # Verify API returns seeded dataset
    app = server_env["app"]
    pa, h_a, _ = _register_parent(app, "dom@example.com")
    ca_id = pa.post("/auth/children", json={"name": "An"}, headers=h_a).json()["id"]
    agent, h_dev, _, _ = _enroll_new_device(app, pa, h_a, ca_id)

    assert pa.get("/policy/domain-categories?page_size=500").json()["total"] == len(names)
    assert pa.get("/policy/domain-categories?nt6_only=true").json()["total"] == len(NT6_EXEMPT_DOMAINS)
    assert agent.get("/policy/device/domain-categories?doh_only=true", headers=h_dev).json()["total"] == 8
