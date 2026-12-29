"""Script kiểm tra nhanh (chỉ đọc) trạng thái sống Host/DB và toàn bộ tiêu chí nghiệm thu KidGuard."""

from __future__ import annotations

import argparse
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

for _name in ("stdout", "stderr"):
    _stream = getattr(sys, _name, None)
    if _stream is not None and hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.service.sync_client import PinnedTransport, load_pinning_metadata

CRITERIA_GROUPS: list[tuple[str, list[str]]] = [
    (
        "F1 — Thời gian, lịch 7x48, lùi giờ 3h, giữ khóa & Tray Session 1",
        [
            "test_n3_f1_quota_3m_schedule_7x48_idle_5m_grace_60s_clock_rollback_3h_and_app_groups",
            "test_n3_lock_persistence_relock_and_tray_session1_enforcement",
        ],
    ),
    (
        "F2 — App SHA-256 đổi tên, DNS 60 miền (≥95% / 0 FP), SafeSearch, DoH, NT6, NT4",
        [
            "test_n4_f2_app_controller_renamed_notepad_sha256_terminate_nt2_and_nt4",
            "test_n5_f2_dns_proxy_safesearch_60_domains_zero_fp_doh_nt6_nt2_and_nt4",
            "test_domain_categories_dataset_and_appendix_safety",
        ],
    ),
    (
        "F3 & NT5 — 7 trường NT2, idempotency, báo cáo đồng nhất, xóa 90 ngày/wipe, PRIVACY/README",
        [
            "test_sqlite_wal_mode_and_90_day_retention",
            "test_events_7_fields_nt2_and_idempotency_dedup",
            "test_wipe_child_data_server_and_agent_offline_queue",
            "test_reports_f3_nt5_consistency",
            "test_d3_privacy_and_readme_docs_complete",
        ],
    ),
    (
        "F4 & NT3 — Ghép đôi 8 ký tự, WS < 5s, HMAC policy, Audit log, Xin giờ & Báo chặn nhầm",
        [
            "test_enrollment_8_char_jwt_15m_refresh_rotation_and_revocation",
            "test_policy_crud_versioning_hmac_and_nt6_guard",
            "test_heartbeat_60s_policy_outdated_clock_skew_and_commands",
            "test_websocket_urgent_commands_latency_and_ack",
            "test_child_requests_nt3_and_parent_review",
            "test_d4_full_e2e_server_service_tray_dashboard_flow",
            "test_d4_bugfixes_online_dedup_policy_sync_noise_and_notifications",
        ],
    ),
    (
        "F5 — TLS pinning, Argon2id, lockout 5 lần, CSRF, 429, RBAC/IDOR, DPAPI/AES, ACL & chống ẩn F5",
        [
            "test_tls_cert_generation_and_pinning",
            "test_aes_gcm_encryption_and_no_hardcoded_key",
            "test_auth_argon2id_password_policy_lockout_and_cookies",
            "test_csrf_protection_on_all_write_methods",
            "test_ip_rate_limiter_enforces_429",
            "test_rbac_3_roles_and_sql_anti_idor",
            "test_n1_local_store_wal_dpapi_acl_and_offline_expiry",
            "test_n2_tls_pinning_enrollment_hmac_ws_offline_idempotency_and_wipe",
            "test_n6_ipc_bearer_auth_f5_anti_stealth_service_stop_and_install_dry_run",
            "test_d1_tray_ipc_client_controller_and_f5_anti_stealth",
            "test_d2_dashboard_ssr_auth_csrf_lockout_and_anti_idor",
        ],
    ),
]


def _record(results: list[tuple[bool, str, str]], ok: bool, name: str, detail: str) -> None:
    results.append((ok, name, detail))
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag}] {name}: {detail}")


def run_live_checks(server_url: str) -> list[tuple[bool, str, str]]:
    results: list[tuple[bool, str, str]] = []
    print("=== 1. KIỂM TRA TRỰC TIẾP HOST & CSDL (CHỈ ĐỌC) ===")

    # 1) TLS 1.2+ /health + Certificate Pinning + auth guards
    ca_path = REPO_ROOT / "certs" / "ca.crt"
    pin_path = REPO_ROOT / "certs" / "pinning.json"
    if not ca_path.is_file() or not pin_path.is_file():
        _record(results, False, "TLS & Pinning", "Thiếu certs/ca.crt hoặc certs/pinning.json")
    else:
        try:
            meta = load_pinning_metadata(pin_path)
            with PinnedTransport(
                server_url,
                meta["server_cert_sha256"],
                ca_cert_path=ca_path,
                pinned_spki_sha256_b64=meta.get("server_spki_sha256_b64") or None,
                timeout=3.0,
            ) as tr:
                r_health = tr.get("/health")
                _record(
                    results,
                    r_health.status_code == 200,
                    "TLS 1.2+ /health & Pinning",
                    f"HTTP {r_health.status_code} ({server_url})",
                )
                r_rep = tr.get("/reports/children/1")
                r_cmd = tr.post("/commands", json={"device_id": "probe", "command_type": "unlock"})
                guard_ok = r_rep.status_code == 401 and r_cmd.status_code in (401, 403)
                _record(
                    results,
                    guard_ok,
                    "Chặn API không xác thực",
                    f"GET /reports -> {r_rep.status_code}, POST /commands -> {r_cmd.status_code}",
                )
        except Exception as exc:
            _record(results, False, "TLS 1.2+ /health & Pinning", str(exc))

    # 2) DB read-only checks
    db_path = REPO_ROOT / "kidguard_server.db"
    if not db_path.is_file():
        _record(results, False, "CSDL kidguard_server.db", f"Không tìm thấy {db_path}")
    else:
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
        try:
            dev = conn.execute(
                "SELECT id, name, policy_version, last_heartbeat FROM devices "
                "WHERE revoked = 0 ORDER BY last_heartbeat DESC LIMIT 1"
            ).fetchone()
            pol = conn.execute(
                "SELECT version FROM policies WHERE is_active = 1 ORDER BY version DESC LIMIT 1"
            ).fetchone()
            active_ver = int(pol[0]) if pol else None
            if dev and dev[3]:
                dev_ver = int(dev[2] or 0)
                ver_ok = active_ver is None or dev_ver == active_ver
                _record(
                    results,
                    ver_ok,
                    "Thiết bị VM & đồng bộ policy",
                    f"{dev[1]} (v{dev_ver}/{active_ver}), heartbeat={dev[3]}",
                )
            else:
                _record(results, False, "Thiết bị VM & đồng bộ policy", "Chưa có thiết bị active có heartbeat")

            cat_count = int(conn.execute("SELECT COUNT(*) FROM domain_categories").fetchone()[0])
            nt6_row = conn.execute(
                "SELECT domain FROM domain_categories WHERE is_nt6_exempt = 1 AND domain = 'tongdai111.vn'"
            ).fetchone()
            _record(
                results,
                cat_count >= 200 and nt6_row is not None,
                "Phân loại miền & NT6",
                f"{cat_count} mục (>=200), tongdai111.vn={'OK' if nt6_row else 'THIẾU'}",
            )

            bad_subj = int(
                conn.execute(
                    "SELECT COUNT(*) FROM events "
                    "WHERE subject LIKE '%http://%' OR subject LIKE '%https://%' OR subject LIKE '%/%'"
                ).fetchone()[0]
            )
            _record(
                results,
                bad_subj == 0,
                "NT2 không lưu URL đầy đủ",
                f"{bad_subj} dòng vi phạm trong bảng events",
            )

            evt_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            aud_count = int(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])
            _record(
                results,
                evt_count > 0 and aud_count > 0,
                "Dữ liệu F3/F4 (events & audit)",
                f"events={evt_count}, audit_logs={aud_count}",
            )
        finally:
            conn.close()

    # 3) Icon asset check
    ico = REPO_ROOT / "assets" / "kidguard.ico"
    ico_ok = ico.is_file() and ico.stat().st_size > 0
    size_str = f"{ico.stat().st_size} bytes" if ico.is_file() else "không tồn tại"
    _record(results, ico_ok, "Tài nguyên icon Taskbar", f"assets/kidguard.ico ({size_str})")
    return results


def run_pytest_checks() -> tuple[list[tuple[bool, str, str]], bool]:
    print("\n=== 2. CHẠY BỘ KIỂM THỬ TỰ ĐỘNG (PYTEST) ===")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v", "--tb=short"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    status_by_test: dict[str, str] = {}
    for line in output.splitlines():
        m = re.search(r"::(test_[A-Za-z0-9_]+)\s+(PASSED|FAILED|ERROR|SKIPPED)", line)
        if m:
            status_by_test[m.group(1)] = m.group(2)

    results: list[tuple[bool, str, str]] = []
    for label, tests in CRITERIA_GROUPS:
        passed = sum(1 for t in tests if status_by_test.get(t) == "PASSED")
        failed = [t for t in tests if status_by_test.get(t) != "PASSED"]
        ok = passed == len(tests)
        detail = f"{passed}/{len(tests)} PASSED"
        if failed:
            detail += f" (chưa đạt: {', '.join(failed)})"
        _record(results, ok, label, detail)

    if proc.returncode != 0:
        print("\n--- Trích xuất lỗi pytest ---")
        for line in output.splitlines():
            if any(k in line for k in ("FAILED", "ERROR", "AssertionError", "E ")):
                print(line)

    return results, proc.returncode == 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Kiểm tra nhanh toàn bộ tiêu chí KidGuard.")
    parser.add_argument("--server-url", default="https://127.0.0.1:8443")
    parser.add_argument("--skip-pytest", action="store_true")
    args = parser.parse_args(argv)

    all_results = run_live_checks(args.server_url)
    pytest_ok = True
    if not args.skip_pytest:
        pt_results, pytest_ok = run_pytest_checks()
        all_results.extend(pt_results)

    passed = sum(1 for ok, _, _ in all_results if ok)
    total = len(all_results)
    print(f"\n=== TỔNG KẾT: PASS {passed}/{total} ===")
    return 0 if (passed == total and pytest_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
