"""[N1.1] SQLite local cache (WAL) tại %ProgramData%\\KidGuard\\ cho OGK-Agent.

Lưu trữ cục bộ:
- Bản sao chính sách gần nhất (`policy_version` + chữ ký toàn vẹn `HMAC-SHA256`)
- Trạng thái quota đã dùng trong ngày (`quota_state`)
- Hàng đợi sự kiện ngoại tuyến kèm `idempotency_key` chống trùng (`event_queue`)
- Bảng phân loại tên miền (`domain_categories`) và kho key-value (`kv_store`)

Ghi chú: Đã tích hợp mã hóa bí mật thiết bị bằng DPAPI / AES-GCM env ([N1.2])
và theo dõi trạng thái mất kết nối ngoại tuyến ([N1.3]).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent.service.acl_setup import dpapi_protect, dpapi_unprotect
from shared.constants import (
    EVENT_TYPES,
    RETENTION_DAYS,
    canonicalize_policy_payload,
    extract_second_level_domain,
)

_FORBIDDEN_SUBJECT_TOKENS: tuple[str, ...] = (
    "://",
    "/",
    "\\",
    "?",
    "#",
    "&",
    "=",
    "\n",
    "\r",
)


class PolicyIntegrityError(ValueError):
    """Ném ra khi chữ ký toàn vẹn HMAC-SHA256 của chính sách bị thiếu hoặc sai lệch."""


def default_data_dir() -> Path:
    """Trả về thư mục dữ liệu cục bộ của OGK-Agent (%ProgramData%\\KidGuard\\)."""
    env_dir = os.environ.get("KIDGUARD_AGENT_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KidGuard"
    return Path.home() / ".kidguard-agent"


def default_db_path() -> Path:
    """Trả về đường dẫn tệp SQLite cache mặc định của OGK-Agent."""
    return default_data_dir() / "agent_cache.db"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def compute_policy_hmac(
    child_id: int,
    version: int,
    rules: dict[str, Any],
    secret: str,
) -> str:
    """Tính chữ ký HMAC-SHA256 hex chữ thường khớp chuẩn canonical JSON của OGK-Server."""
    canonical = canonicalize_policy_payload(child_id=child_id, version=version, rules=rules)
    return hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_policy_hmac(
    child_id: int,
    version: int,
    rules: dict[str, Any],
    signature: str,
    secret: str,
) -> bool:
    """Xác minh chữ ký toàn vẹn HMAC-SHA256 bằng phép so sánh hằng thời gian."""
    if not signature or not secret or not isinstance(rules, dict):
        return False
    expected = compute_policy_hmac(
        child_id=child_id,
        version=version,
        rules=rules,
        secret=secret,
    )
    return hmac.compare_digest(expected, signature.strip().lower())


def validate_event_subject(event_type: str, subject: str) -> str:
    """Kiểm tra chặt trường subject theo đúng lược đồ tối giản NT2 của server/schemas.py."""
    if event_type not in EVENT_TYPES:
        raise ValueError(f"Loại sự kiện không hợp lệ: {event_type}")

    cleaned = (subject or "").strip()
    if not cleaned:
        raise ValueError("subject không được để trống.")
    if any(tok in cleaned for tok in _FORBIDDEN_SUBJECT_TOKENS):
        raise ValueError(
            "Cấm lưu URL đầy đủ hoặc đường dẫn tệp trong trường subject (NT2)."
        )

    if event_type in ("domain_query", "blocked_domain"):
        return extract_second_level_domain(cleaned)

    if event_type in ("app_start", "app_stop", "blocked_app"):
        if " - " in cleaned or len(cleaned) > 120:
            raise ValueError(
                "Chỉ được lưu tên ứng dụng, không lưu tiêu đề cửa sổ (NT2)."
            )
        return cleaned

    if len(cleaned) > 255:
        raise ValueError("Trường subject vượt quá độ dài tối đa 255 ký tự.")
    return cleaned


class LocalStore:
    """SQLite local cache chế độ WAL tại %ProgramData%\\KidGuard\\agent_cache.db."""

    def __init__(
        self,
        db_path: Path | None = None,
        use_dpapi_local_machine: bool = False,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._use_local_machine = use_dpapi_local_machine
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")

            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS kv_store (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    is_protected INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_cache (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_id INTEGER,
                    child_id INTEGER NOT NULL,
                    version INTEGER NOT NULL,
                    rules_json TEXT NOT NULL,
                    hmac_signature TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS quota_state (
                    date_key TEXT PRIMARY KEY,
                    used_sec REAL NOT NULL DEFAULT 0,
                    bonus_sec REAL NOT NULL DEFAULT 0,
                    app_group_used_json TEXT NOT NULL DEFAULT '{}',
                    warnings_sent_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL,
                    device_id TEXT,
                    child_id INTEGER,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id INTEGER,
                    synced INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS ix_event_queue_synced
                    ON event_queue(synced, id);

                CREATE TABLE IF NOT EXISTS domain_categories (
                    domain TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    is_nt6_exempt INTEGER NOT NULL DEFAULT 0,
                    is_doh_endpoint INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Tương thích ngược nếu DB cũ được tạo từ [N1.1] chưa có cột is_protected
            cols = {
                str(r[1])
                for r in cur.execute("PRAGMA table_info(kv_store);").fetchall()
            }
            if "is_protected" not in cols:
                cur.execute(
                    "ALTER TABLE kv_store ADD COLUMN is_protected INTEGER NOT NULL DEFAULT 0;"
                )
            self._conn.commit()

    def get_journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row else ""

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Key-Value & Bí mật thiết bị (DPAPI — [N1.2]) ---

    def set_kv(self, key: str, value: str, protect: bool = False) -> None:
        stored = (
            dpapi_protect(str(value), use_local_machine=self._use_local_machine)
            if protect
            else str(value)
        )
        now_iso = _utcnow().isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO kv_store(key, value, is_protected, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    is_protected = excluded.is_protected,
                    updated_at = excluded.updated_at
                """,
                (key, stored, 1 if protect else 0, now_iso),
            )
            self._conn.commit()

    def get_kv(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value, is_protected FROM kv_store WHERE key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return default
        if row["is_protected"]:
            return dpapi_unprotect(str(row["value"]))
        return str(row["value"])

    def delete_kv(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM kv_store WHERE key = ?", (key,))
            self._conn.commit()

    def save_credentials(
        self,
        device_id: str,
        child_id: int,
        access_token: str,
        refresh_token: str,
        device_fingerprint: str,
    ) -> None:
        self.set_kv("device_id", device_id, protect=False)
        self.set_kv("child_id", str(int(child_id)), protect=False)
        self.set_kv("device_fingerprint", device_fingerprint, protect=False)
        self.set_kv("access_token", access_token, protect=True)
        self.set_kv("refresh_token", refresh_token, protect=True)

    def load_credentials(self) -> dict[str, Any] | None:
        device_id = self.get_kv("device_id")
        child_id_raw = self.get_kv("child_id")
        if not device_id or not child_id_raw:
            return None
        return {
            "device_id": device_id,
            "child_id": int(child_id_raw),
            "device_fingerprint": self.get_kv("device_fingerprint", "") or "",
            "access_token": self.get_kv("access_token", "") or "",
            "refresh_token": self.get_kv("refresh_token", "") or "",
        }

    def update_tokens(self, access_token: str, refresh_token: str | None = None) -> None:
        self.set_kv("access_token", access_token, protect=True)
        if refresh_token:
            self.set_kv("refresh_token", refresh_token, protect=True)

    def clear_credentials(self) -> None:
        for k in (
            "device_id",
            "child_id",
            "access_token",
            "refresh_token",
            "last_online_at",
            "offline_elapsed_sec",
        ):
            self.delete_kv(k)

    # --- Theo dõi mốc đồng bộ & thời lượng ngoại tuyến ([N1.3]) ---

    def record_server_contact(self, server_time: datetime | None = None) -> str:
        """Ghi nhận thời điểm liên lạc server thành công gần nhất và đặt lại bộ đếm offline."""
        ref = server_time or _utcnow()
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        iso_ts = ref.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.set_kv("last_online_at", iso_ts, protect=False)
            self.set_kv("offline_elapsed_sec", "0.0", protect=False)
        return iso_ts

    def accumulate_offline_elapsed(self, delta_sec: float) -> float:
        """Cộng dồn số giây offline đo bằng đồng hồ đơn điệu (chống lùi đồng hồ Windows)."""
        with self._lock:
            raw = self.get_kv("offline_elapsed_sec", "0.0")
            try:
                current = max(0.0, float(raw if raw is not None else 0.0))
            except (TypeError, ValueError):
                current = 0.0
            if delta_sec <= 0:
                return current
            updated = current + float(delta_sec)
            self.set_kv("offline_elapsed_sec", f"{updated:.6f}", protect=False)
            return updated

    def get_offline_tracking_state(self) -> dict[str, Any]:
        """Đọc mốc lần cuối online (UTC datetime hoặc None) và tổng giây offline đã tích lũy."""
        with self._lock:
            raw_last = self.get_kv("last_online_at")
            raw_elapsed = self.get_kv("offline_elapsed_sec", "0.0")

        last_online_at: datetime | None = None
        if raw_last:
            try:
                parsed = datetime.fromisoformat(str(raw_last))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                last_online_at = parsed.astimezone(timezone.utc)
            except ValueError:
                last_online_at = None

        try:
            elapsed = max(0.0, float(raw_elapsed if raw_elapsed is not None else 0.0))
        except (TypeError, ValueError):
            elapsed = 0.0

        return {
            "last_online_at": last_online_at,
            "offline_elapsed_sec": elapsed,
        }

    # --- Bản sao chính sách (policy_version + HMAC-SHA256) ---

    def save_policy(
        self,
        child_id: int,
        version: int,
        rules: dict[str, Any],
        hmac_signature: str,
        policy_id: int | None = None,
        hmac_secret: str | None = None,
        require_hmac: bool = False,
    ) -> bool:
        """Lưu policy gần nhất; từ chối nếu require_hmac=True mà thiếu khóa hoặc sai HMAC."""
        if require_hmac and not hmac_secret:
            return False
        if hmac_secret and not verify_policy_hmac(
            child_id=child_id,
            version=version,
            rules=rules,
            signature=hmac_signature,
            secret=hmac_secret,
        ):
            return False

        canonical_rules = json.dumps(
            rules, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        now_iso = _utcnow().isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO policy_cache(
                    id, policy_id, child_id, version, rules_json, hmac_signature, updated_at
                )
                VALUES (1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    policy_id = excluded.policy_id,
                    child_id = excluded.child_id,
                    version = excluded.version,
                    rules_json = excluded.rules_json,
                    hmac_signature = excluded.hmac_signature,
                    updated_at = excluded.updated_at
                """,
                (
                    policy_id,
                    int(child_id),
                    int(version),
                    canonical_rules,
                    str(hmac_signature),
                    now_iso,
                ),
            )
            self._conn.commit()
        return True

    def load_policy(
        self,
        hmac_secret: str | None = None,
        strict: bool = False,
    ) -> dict[str, Any] | None:
        """Đọc policy trong cache; phát hiện chỉnh sửa trái phép khi truyền hmac_secret."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT policy_id, child_id, version, rules_json, hmac_signature, updated_at
                FROM policy_cache
                WHERE id = 1
                """
            ).fetchone()
        if row is None:
            return None
        try:
            rules = json.loads(row["rules_json"])
        except ValueError as exc:
            if strict:
                raise PolicyIntegrityError("Nội dung policy cache không phải JSON hợp lệ.") from exc
            return None
        if not isinstance(rules, dict):
            if strict:
                raise PolicyIntegrityError("Nội dung policy cache phải là JSON object.")
            return None

        if hmac_secret and not verify_policy_hmac(
            child_id=int(row["child_id"]),
            version=int(row["version"]),
            rules=rules,
            signature=str(row["hmac_signature"]),
            secret=hmac_secret,
        ):
            if strict:
                raise PolicyIntegrityError(
                    "Chữ ký HMAC-SHA256 của policy cache không khớp (nghi bị chỉnh sửa)."
                )
            return None

        return {
            "id": row["policy_id"],
            "child_id": int(row["child_id"]),
            "version": int(row["version"]),
            "rules": rules,
            "hmac_signature": str(row["hmac_signature"]),
            "updated_at": str(row["updated_at"]),
        }

    # --- Trạng thái quota đã dùng trong ngày ---

    def load_quota_state(self, date_key: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT date_key, used_sec, bonus_sec, app_group_used_json, warnings_sent_json
                FROM quota_state
                WHERE date_key = ?
                """,
                (date_key,),
            ).fetchone()
        if row is None:
            return {
                "date_key": date_key,
                "used_sec": 0.0,
                "bonus_sec": 0.0,
                "app_group_used": {},
                "warnings_sent": [],
            }
        try:
            group_used = json.loads(row["app_group_used_json"])
        except ValueError:
            group_used = {}
        try:
            warnings_sent = json.loads(row["warnings_sent_json"])
        except ValueError:
            warnings_sent = []
        return {
            "date_key": str(row["date_key"]),
            "used_sec": float(row["used_sec"]),
            "bonus_sec": float(row["bonus_sec"]),
            "app_group_used": group_used if isinstance(group_used, dict) else {},
            "warnings_sent": warnings_sent if isinstance(warnings_sent, list) else [],
        }

    def save_quota_state(
        self,
        date_key: str,
        used_sec: float,
        bonus_sec: float,
        app_group_used: dict[str, float] | None = None,
        warnings_sent: list[int] | None = None,
    ) -> None:
        now_iso = _utcnow().isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO quota_state(
                    date_key, used_sec, bonus_sec, app_group_used_json, warnings_sent_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(date_key) DO UPDATE SET
                    used_sec = excluded.used_sec,
                    bonus_sec = excluded.bonus_sec,
                    app_group_used_json = excluded.app_group_used_json,
                    warnings_sent_json = excluded.warnings_sent_json,
                    updated_at = excluded.updated_at
                """,
                (
                    date_key,
                    max(0.0, float(used_sec)),
                    max(0.0, float(bonus_sec)),
                    json.dumps(app_group_used or {}, sort_keys=True),
                    json.dumps(sorted(set(int(x) for x in (warnings_sent or [])))),
                    now_iso,
                ),
            )
            self._conn.commit()

    # --- Hàng đợi sự kiện ngoại tuyến kèm idempotency_key (NT2, F3) ---

    def enqueue_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int = 0,
        policy_id: int | None = None,
        ts: datetime | None = None,
        idempotency_key: str | None = None,
        device_id: str | None = None,
        child_id: int | None = None,
    ) -> str:
        safe_subject = validate_event_subject(event_type, subject)
        idem_key = (idempotency_key or str(uuid.uuid4())).strip()
        if len(idem_key) < 4:
            raise ValueError("idempotency_key tối thiểu 4 ký tự.")

        ts_utc = ts or _utcnow()
        if ts_utc.tzinfo is None:
            ts_utc = ts_utc.replace(tzinfo=timezone.utc)
        ts_iso = ts_utc.astimezone(timezone.utc).isoformat()
        now_iso = _utcnow().isoformat()

        creds = self.load_credentials() if (device_id is None or child_id is None) else None
        resolved_device_id = device_id or (creds["device_id"] if creds else None)
        resolved_child_id = (
            child_id if child_id is not None else (creds["child_id"] if creds else None)
        )

        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO event_queue(
                    idempotency_key, ts, device_id, child_id, type, subject,
                    duration_sec, policy_id, synced, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    idem_key,
                    ts_iso,
                    resolved_device_id,
                    resolved_child_id,
                    event_type,
                    safe_subject,
                    max(0, min(86400, int(duration_sec))),
                    policy_id,
                    now_iso,
                ),
            )
            self._conn.commit()
        return idem_key

    def get_unsynced_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id
                FROM event_queue
                WHERE synced = 0
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item: dict[str, Any] = {
                "idempotency_key": str(r["idempotency_key"]),
                "ts": str(r["ts"]),
                "type": str(r["type"]),
                "subject": str(r["subject"]),
                "duration_sec": int(r["duration_sec"]),
                "policy_id": r["policy_id"],
            }
            if r["device_id"]:
                item["device_id"] = str(r["device_id"])
            if r["child_id"] is not None:
                item["child_id"] = int(r["child_id"])
            out.append(item)
        return out

    def mark_events_synced(self, idempotency_keys: list[str]) -> int:
        if not idempotency_keys:
            return 0
        placeholders = ",".join("?" for _ in idempotency_keys)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE event_queue SET synced = 1 WHERE idempotency_key IN ({placeholders})",
                tuple(idempotency_keys),
            )
            self._conn.commit()
            return cur.rowcount or 0

    def count_unsynced_events(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM event_queue WHERE synced = 0"
            ).fetchone()
        return int(row["cnt"] if row else 0)

    def cleanup_old_events(
        self,
        retention_days: int = RETENTION_DAYS,
        now: datetime | None = None,
    ) -> int:
        """Dọn sự kiện đã đồng bộ và bản ghi quota_state cũ hơn retention_days (mặc định 90 ngày)."""
        ref = (now or _utcnow()).astimezone(timezone.utc)
        cutoff_dt = ref - timedelta(days=max(1, int(retention_days)))
        cutoff_iso = cutoff_dt.isoformat()
        cutoff_date_key = cutoff_dt.date().isoformat()
        with self._lock:
            del_events = self._conn.execute(
                "DELETE FROM event_queue WHERE synced = 1 AND ts < ?",
                (cutoff_iso,),
            ).rowcount or 0
            self._conn.execute(
                "DELETE FROM quota_state WHERE date_key < ?",
                (cutoff_date_key,),
            )
            self._conn.commit()
        return del_events

    # --- Danh mục phân loại tên miền (cache cục bộ) ---

    def replace_domain_categories(self, items: list[dict[str, Any]]) -> int:
        now_iso = _utcnow().isoformat()
        rows = []
        for item in items:
            domain = str(item.get("domain", "")).strip().lower().strip(".")
            category = str(item.get("category", "uncategorized")).strip().lower()
            if not domain:
                continue
            rows.append(
                (
                    domain,
                    category,
                    1 if item.get("is_nt6_exempt") else 0,
                    1 if item.get("is_doh_endpoint") else 0,
                    now_iso,
                )
            )
        with self._lock:
            self._conn.execute("DELETE FROM domain_categories")
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO domain_categories(
                    domain, category, is_nt6_exempt, is_doh_endpoint, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def load_domain_categories(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, category, is_nt6_exempt, is_doh_endpoint
                FROM domain_categories
                """
            ).fetchall()
        return [
            {
                "domain": str(r["domain"]),
                "category": str(r["category"]),
                "is_nt6_exempt": bool(r["is_nt6_exempt"]),
                "is_doh_endpoint": bool(r["is_doh_endpoint"]),
            }
            for r in rows
        ]

    # --- Xóa dữ liệu cục bộ (chuẩn bị cho lệnh wipe_local_data) ---

    def wipe_local_data(self) -> dict[str, int]:
        """Xóa sạch sự kiện và trạng thái quota cục bộ."""
        with self._lock:
            del_events = self._conn.execute("DELETE FROM event_queue").rowcount or 0
            del_quota = self._conn.execute("DELETE FROM quota_state").rowcount or 0
            self._conn.commit()
        return {
            "deleted_events": del_events,
            "deleted_quota_rows": del_quota,
        }
