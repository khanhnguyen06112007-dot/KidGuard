"""Cấu hình SQLAlchemy 2.0 với SQLite chế độ WAL và ràng buộc khóa ngoại."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from server.config import get_settings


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
