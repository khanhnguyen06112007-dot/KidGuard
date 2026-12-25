"""Router /audit/*: nhật ký kiểm toán minh bạch cho parent, child-view (NT5) và Agent."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import AuditLog, Device, User
from server.schemas import AuditLogListResponse, AuditLogOut
from server.security import (
    get_authorized_child,
    get_current_device,
    require_any_role,
    scope_child_owned_query,
)

router = APIRouter(prefix="/audit", tags=["audit"])


def _safe_json_load(raw: str | None):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def _audit_to_out(entry: AuditLog) -> AuditLogOut:
    return AuditLogOut(
        id=entry.id,
        actor_user_id=entry.actor_user_id,
        actor_email=entry.actor_email,
        child_id=entry.child_id,
        action=entry.action,
        target_type=entry.target_type,
        target_id=entry.target_id,
        ip_address=entry.ip_address,
        old_value=_safe_json_load(entry.old_value_json),
        new_value=_safe_json_load(entry.new_value_json),
        created_at=entry.created_at,
    )


def _query_audit_logs_for_user(
    db: Session,
    user: User,
    child_id: int | None,
    action: str | None,
    page: int,
    page_size: int,
) -> AuditLogListResponse:
    if child_id is not None:
        get_authorized_child(db, user, child_id, write=False)

    base_stmt = scope_child_owned_query(
        select(AuditLog), AuditLog, user, child_id=child_id, write=False
    )
    count_stmt = scope_child_owned_query(
        select(func.count(AuditLog.id)), AuditLog, user, child_id=child_id, write=False
    )

    if action and action.strip():
        clean_action = action.strip()
        base_stmt = base_stmt.where(AuditLog.action == clean_action)
        count_stmt = count_stmt.where(AuditLog.action == clean_action)

    total = int(db.execute(count_stmt).scalar() or 0)
    rows = (
        db.execute(
            base_stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return AuditLogListResponse(
        items=[_audit_to_out(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    child_id: int | None = Query(default=None),
    action: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Xem nhật ký kiểm toán (mở cho cả parent và child-view theo nguyên tắc NT5)."""
    return _query_audit_logs_for_user(db, user, child_id, action, page, page_size)


@router.get("/children/{child_id}", response_model=AuditLogListResponse)
def list_child_audit_logs(
    child_id: int,
    action: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Alias xem nhật ký kiểm toán theo child_id (chống IDOR tầng SQL)."""
    return _query_audit_logs_for_user(db, user, child_id, action, page, page_size)


@router.get("/device", response_model=AuditLogListResponse)
def list_device_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Cho phép Agent/Tray UI lấy nhật ký thay đổi luật của chính trẻ sở hữu thiết bị (NT5)."""
    total = int(
        db.execute(
            select(func.count(AuditLog.id)).where(AuditLog.child_id == device.child_id)
        ).scalar()
        or 0
    )
    rows = (
        db.execute(
            select(AuditLog)
            .where(AuditLog.child_id == device.child_id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return AuditLogListResponse(
        items=[_audit_to_out(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )
