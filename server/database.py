"""Cấu hình SQLAlchemy 2.0 với SQLite chế độ WAL và ràng buộc khóa ngoại."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import Engine, create_engine, delete, event, or_, select, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from server.config import get_settings

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Base class cho toàn bộ ORM model của OGK-Server."""


def _configure_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA busy_timeout=5000;")
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
    finally:
        cursor.close()


def create_db_engine(database_url: str | None = None) -> Engine:
    """Tạo SQLAlchemy Engine; tự động bật WAL & foreign_keys cho SQLite."""
    url = database_url or get_settings().database_url
    is_sqlite = url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}
    eng = create_engine(url, connect_args=connect_args, future=True)
    if is_sqlite:
        event.listen(eng, "connect", _configure_sqlite_pragmas)
    return eng


engine = create_db_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    """Dependency cung cấp SQLAlchemy Session cho từng request FastAPI."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db(target_engine: Engine | None = None) -> None:
    """Khởi tạo toàn bộ bảng dữ liệu đã khai báo trong server.models."""
    import server.models  # noqa: F401  # đảm bảo mọi model được đăng ký vào Base.metadata

    Base.metadata.create_all(bind=target_engine or engine)


def get_journal_mode(target_engine: Engine | None = None) -> str:
    """Trả về chế độ journal_mode hiện tại của SQLite (kỳ vọng 'wal' với file DB)."""
    eng = target_engine or engine
    with eng.connect() as conn:
        result = conn.execute(text("PRAGMA journal_mode;")).scalar()
        return str(result).lower() if result is not None else ""


def purge_expired_data(
    db: Session,
    retention_days: int | None = None,
    now: datetime | None = None,
) -> dict[str, int]:
    """Xóa dữ liệu quá thời hạn lưu trữ (mặc định 90 ngày — F3) và các mã/phiên hết hạn."""
    from server.models import AuditLog, ChildRequest, Command, EnrollmentCode, Event, UserSession

    now_utc = now or datetime.now(timezone.utc)
    days = retention_days if retention_days is not None else get_settings().retention_days
    cutoff = now_utc - timedelta(days=days)
    code_cutoff = now_utc - timedelta(days=1)
    revoked_session_cutoff = now_utc - timedelta(days=7)

    deleted_counts: dict[str, int] = {}

    res_events = db.execute(
        delete(Event).where(or_(Event.ts < cutoff, Event.created_at < cutoff))
    )
    deleted_counts["events"] = res_events.rowcount or 0

    res_audit = db.execute(delete(AuditLog).where(AuditLog.created_at < cutoff))
    deleted_counts["audit_logs"] = res_audit.rowcount or 0

    res_requests = db.execute(
        delete(ChildRequest).where(
            ChildRequest.status != "pending",
            ChildRequest.created_at < cutoff,
        )
    )
    deleted_counts["requests"] = res_requests.rowcount or 0

    res_commands = db.execute(delete(Command).where(Command.created_at < cutoff))
    deleted_counts["commands"] = res_commands.rowcount or 0

    res_codes = db.execute(delete(EnrollmentCode).where(EnrollmentCode.expires_at < code_cutoff))
    deleted_counts["enrollment_codes"] = res_codes.rowcount or 0

    res_sessions = db.execute(
        delete(UserSession).where(
            or_(
                UserSession.expires_at < now_utc,
                (UserSession.revoked.is_(True)) & (UserSession.created_at < revoked_session_cutoff),
            )
        )
    )
    deleted_counts["sessions"] = res_sessions.rowcount or 0

    db.commit()
    return deleted_counts


async def retention_cleanup_loop(
    session_factory: sessionmaker[Session] = SessionLocal,
    interval_hours: float = 24.0,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Tác vụ nền định kỳ dọn dẹp dữ liệu quá 90 ngày, không làm sập server khi gặp lỗi."""
    interval_sec = max(interval_hours * 3600.0, 1.0)
    while True:
        try:
            with session_factory() as db:
                counts = purge_expired_data(db)
            total = sum(counts.values())
            if total > 0:
                logger.info("Đã dọn dẹp %d bản ghi quá hạn: %s", total, counts)
        except Exception:
            logger.exception("Lỗi khi chạy tác vụ nền dọn dữ liệu quá hạn.")

        if stop_event is not None:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_sec)
                return
            except asyncio.TimeoutError:
                continue
        else:
            await asyncio.sleep(interval_sec)


def seed_domain_categories(
    db: Session,
    json_path: Path | None = None,
) -> int:
    """Nạp idempotent danh mục phân loại tên miền từ data/domain_categories.json vào SQLite."""
    from server.models import DomainCategory

    target_path = (
        json_path
        if json_path is not None
        else Path(__file__).resolve().parent.parent / "data" / "domain_categories.json"
    )
    if not target_path.exists():
        logger.warning("Không tìm thấy tệp phân loại tên miền: %s", target_path)
        return 0

    data = json.loads(target_path.read_text(encoding="utf-8"))
    entries = data.get("domains", [])
    existing_domains = set(db.execute(select(DomainCategory.domain)).scalars().all())

    to_insert: list[DomainCategory] = []
    seen: set[str] = set()
    for item in entries:
        domain = str(item.get("domain", "")).strip().lower().lstrip(".").rstrip(".")
        if not domain or domain in existing_domains or domain in seen:
            continue
        seen.add(domain)
        to_insert.append(
            DomainCategory(
                domain=domain,
                category=str(item["category"]).strip().lower(),
                is_nt6_exempt=bool(item.get("is_nt6_exempt", False)),
                is_doh_endpoint=bool(item.get("is_doh_endpoint", False)),
                source="builtin",
            )
        )

    if to_insert:
        db.add_all(to_insert)
        db.commit()
    return len(to_insert)
