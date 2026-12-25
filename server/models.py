"""Mô hình dữ liệu ORM đầy đủ (11 bảng) cho OGK-Server."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.database import Base
from shared.constants import (
    COMMAND_TYPES,
    DOMAIN_CATEGORIES,
    EVENT_TYPES,
    USER_ROLES,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sql_in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


class User(Base):
    """Tài khoản người dùng (vai trò: parent, child-view, admin)."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(f"role IN ({_sql_in(USER_ROLES)})", name="ck_users_role"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="parent", index=True, nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    children: Mapped[list["Child"]] = relationship(
        "Child",
        back_populates="parent",
        foreign_keys="Child.parent_id",
        cascade="all, delete-orphan",
    )
    sessions: Mapped[list["UserSession"]] = relationship(
        "UserSession",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class UserSession(Base):
    """Phiên đăng nhập web phía máy chủ (hạn 12 giờ, hỗ trợ CSRF & thu hồi)."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_token_hash: Mapped[str] = mapped_column(
        String(128), unique=True, index=True, nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )

    user: Mapped["User"] = relationship("User", back_populates="sessions")


class Child(Base):
    """Hồ sơ trẻ thuộc một phụ huynh (1 phụ huynh : n trẻ)."""

    __tablename__ = "children"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        unique=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    age_group: Mapped[str] = mapped_column(String(20), default="6-11", nullable=False)
    notes_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    parent: Mapped["User"] = relationship(
        "User",
        back_populates="children",
        foreign_keys=[parent_id],
    )
    child_account: Mapped["User | None"] = relationship(
        "User",
        foreign_keys=[child_user_id],
    )
    devices: Mapped[list["Device"]] = relationship(
        "Device",
        back_populates="child",
        cascade="all, delete-orphan",
    )
    policies: Mapped[list["Policy"]] = relationship(
        "Policy",
        back_populates="child",
        cascade="all, delete-orphan",
    )
    events: Mapped[list["Event"]] = relationship(
        "Event",
        back_populates="child",
        cascade="all, delete-orphan",
    )
    requests: Mapped[list["ChildRequest"]] = relationship(
        "ChildRequest",
        back_populates="child",
        cascade="all, delete-orphan",
    )
    enrollment_codes: Mapped[list["EnrollmentCode"]] = relationship(
        "EnrollmentCode",
        back_populates="child",
        cascade="all, delete-orphan",
    )


class Device(Base):
    """Thiết bị máy tính Windows của trẻ (1 trẻ : m thiết bị)."""

    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(120), default="Windows PC", nullable=False)
    device_fingerprint: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    refresh_token_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    encrypted_metadata: Mapped[str | None] = mapped_column(Text, nullable=True)
    policy_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    child: Mapped["Child"] = relationship("Child", back_populates="devices")
    events: Mapped[list["Event"]] = relationship(
        "Event",
        back_populates="device",
        cascade="all, delete-orphan",
    )
    commands: Mapped[list["Command"]] = relationship(
        "Command",
        back_populates="device",
        cascade="all, delete-orphan",
    )
    requests: Mapped[list["ChildRequest"]] = relationship(
        "ChildRequest",
        back_populates="device",
    )


class EnrollmentCode(Base):
    """Mã ghép đôi 8 ký tự có hạn 10 phút (điểm ghi nhận đồng ý Nghị định 13/2023)."""

    __tablename__ = "enrollment_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(16), unique=True, index=True, nullable=False)
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    consent_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
    used: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_device_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    child: Mapped["Child"] = relationship("Child", back_populates="enrollment_codes")


class Policy(Base):
    """Chính sách có đánh số phiên bản và ký toàn vẹn HMAC-SHA256 (F4)."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("child_id", "version", name="uq_policy_child_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    rules_json: Mapped[str] = mapped_column(Text, nullable=False)
    hmac_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)
    updated_by_user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    child: Mapped["Child"] = relationship("Child", back_populates="policies")


class Event(Base):
    """Sự kiện sử dụng theo đúng lược đồ tối giản 7 trường bắt buộc (F3, NT2)."""

    __tablename__ = "events"
    __table_args__ = (
        CheckConstraint(f"type IN ({_sql_in(EVENT_TYPES)})", name="ck_events_type"),
        Index("ix_events_child_ts", "child_id", "ts"),
        Index("ix_events_child_type_ts", "child_id", "type", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(
        String(128), unique=True, index=True, nullable=False
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    device_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("devices.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    duration_sec: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    policy_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("policies.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True, nullable=False
    )

    child: Mapped["Child"] = relationship("Child", back_populates="events")
    device: Mapped["Device"] = relationship("Device", back_populates="events")


class ChildRequest(Base):
    """Yêu cầu 'Xin thêm giờ' và 'Con nghĩ trang này bị chặn nhầm' từ trẻ (NT3)."""

    __tablename__ = "requests"
    __table_args__ = (
        CheckConstraint(
            "request_type IN ('extra_time', 'false_positive')",
            name="ck_requests_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected')",
            name="ck_requests_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    device_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
    )
    request_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    requested_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True, nullable=False)
    parent_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reviewed_by_user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    child: Mapped["Child"] = relationship("Child", back_populates="requests")
    device: Mapped["Device | None"] = relationship("Device", back_populates="requests")


class Command(Base):
    """Lệnh khẩn từ phụ huynh gửi xuống Agent (độ trễ < 5s qua WebSocket)."""

    __tablename__ = "commands"
    __table_args__ = (
        CheckConstraint(
            f"command_type IN ({_sql_in(COMMAND_TYPES)})",
            name="ck_commands_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'delivered', 'executed', 'failed')",
            name="ck_commands_status",
        ),
        Index("ix_commands_device_status", "device_id", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("devices.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    issued_by_user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    command_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    device: Mapped["Device"] = relationship("Device", back_populates="commands")


class AuditLog(Base):
    """Nhật ký kiểm toán mọi thay đổi (ai, lúc nào, IP, giá trị cũ/mới — NT5, F4)."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_child_created", "child_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    actor_email: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    child_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    action: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True, nullable=False
    )


class DomainCategory(Base):
    """Danh mục phân loại tên miền theo 6 nhóm, cờ NT6 và điểm cuối DoH (F2)."""

    __tablename__ = "domain_categories"
    __table_args__ = (
        CheckConstraint(
            f"category IN ({_sql_in(DOMAIN_CATEGORIES)})",
            name="ck_domain_categories_category",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    is_nt6_exempt: Mapped[bool] = mapped_column(
        Boolean, default=False, index=True, nullable=False
    )
    is_doh_endpoint: Mapped[bool] = mapped_column(
        Boolean, default=False, index=True, nullable=False
    )
    source: Mapped[str] = mapped_column(String(64), default="builtin", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
