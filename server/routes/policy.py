"""Router /policy/*: CRUD chính sách, tự tăng version, ký HMAC-SHA256 và ghi audit_logs (F4)."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Child, Device, DomainCategory, Policy, User
from server.schemas import PolicyHistoryResponse, PolicyOut, PolicyUpdateRequest
from server.security import (
    SecurityConfigError,
    get_authorized_child,
    get_client_ip,
    get_current_device,
    require_any_role,
    require_parent_or_admin,
    sign_policy,
    write_audit_log,
)
from shared.constants import default_policy_rules

router = APIRouter(prefix="/policy", tags=["policy"])


def _policy_to_out(policy: Policy) -> PolicyOut:
    return PolicyOut(
        id=policy.id,
        child_id=policy.child_id,
        version=policy.version,
        rules=json.loads(policy.rules_json),
        hmac_signature=policy.hmac_signature,
        is_active=policy.is_active,
        updated_by_user_id=policy.updated_by_user_id,
        created_at=policy.created_at,
        updated_at=policy.updated_at,
    )


def _sign_or_500(child_id: int, version: int, rules: dict) -> str:
    try:
        return sign_policy(child_id=child_id, version=version, rules=rules)
    except SecurityConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Máy chủ chưa cấu hình POLICY_HMAC_SECRET.",
        ) from exc


def get_or_create_active_policy(
    db: Session,
    child: Child,
    actor: User | None = None,
    ip_address: str = "",
) -> Policy:
    """Lấy chính sách đang hoạt động của trẻ; nếu chưa có thì khởi tạo version 1 mặc định."""
    existing = db.execute(
        select(Policy)
        .where(Policy.child_id == child.id, Policy.is_active.is_(True))
        .order_by(Policy.version.desc())
        .limit(1)
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    rules = default_policy_rules(age_group=child.age_group)
    if actor is not None:
        rules["rule_author"] = actor.full_name.strip() or actor.email
    sig = _sign_or_500(child.id, 1, rules)
    policy = Policy(
        child_id=child.id,
        version=1,
        rules_json=json.dumps(rules, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        hmac_signature=sig,
        is_active=True,
        updated_by_user_id=actor.id if actor is not None else None,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)

    write_audit_log(
        db,
        action="policy.create_default",
        target_type="policy",
        target_id=str(policy.id),
        actor=actor,
        child_id=child.id,
        ip_address=ip_address,
        old_value=None,
        new_value={"version": policy.version, "rules": rules},
    )
    return policy


def _create_new_policy_version(
    db: Session,
    child: Child,
    rules: dict,
    actor: User,
    ip_address: str,
    action: str,
    note: str = "",
) -> Policy:
    old_policy = db.execute(
        select(Policy)
        .where(Policy.child_id == child.id, Policy.is_active.is_(True))
        .order_by(Policy.version.desc())
        .limit(1)
    ).scalar_one_or_none()
    old_snapshot = (
        {"version": old_policy.version, "rules": json.loads(old_policy.rules_json)}
        if old_policy is not None
        else None
    )

    max_ver = db.execute(
        select(func.max(Policy.version)).where(Policy.child_id == child.id)
    ).scalar()
    new_version = int(max_ver or 0) + 1

    rules_copy = dict(rules)
    if not str(rules_copy.get("rule_author", "")).strip():
        rules_copy["rule_author"] = actor.full_name.strip() or actor.email

    sig = _sign_or_500(child.id, new_version, rules_copy)

    db.execute(
        update(Policy)
        .where(Policy.child_id == child.id, Policy.is_active.is_(True))
        .values(is_active=False)
    )
    new_policy = Policy(
        child_id=child.id,
        version=new_version,
        rules_json=json.dumps(
            rules_copy, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ),
        hmac_signature=sig,
        is_active=True,
        updated_by_user_id=actor.id,
    )
    db.add(new_policy)
    db.commit()
    db.refresh(new_policy)

    new_snapshot = {"version": new_policy.version, "rules": rules_copy}
    if note.strip():
        new_snapshot["note"] = note.strip()

    write_audit_log(
        db,
        action=action,
        target_type="policy",
        target_id=str(new_policy.id),
        actor=actor,
        child_id=child.id,
        ip_address=ip_address,
        old_value=old_snapshot,
        new_value=new_snapshot,
    )
    return new_policy


@router.get("", response_model=PolicyOut)
def get_device_policy(
    request: Request,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> PolicyOut:
    """Endpoint cho Agent lấy chính sách active mới nhất kèm chữ ký HMAC-SHA256."""
    child = db.execute(select(Child).where(Child.id == device.child_id)).scalar_one_or_none()
    if child is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy hồ sơ trẻ gắn với thiết bị.",
        )
    policy = get_or_create_active_policy(db, child, ip_address=get_client_ip(request))
    return _policy_to_out(policy)


@router.get("/children/{child_id}", response_model=PolicyOut)
def get_child_policy(
    child_id: int,
    request: Request,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> PolicyOut:
    """Xem chính sách active của trẻ (mở cho parent, child-view và admin theo quyền sở hữu)."""
    child = get_authorized_child(db, user, child_id, write=False)
    policy = get_or_create_active_policy(
        db, child, actor=None, ip_address=get_client_ip(request)
    )
    return _policy_to_out(policy)


@router.get("/children/{child_id}/history", response_model=PolicyHistoryResponse)
def get_child_policy_history(
    child_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> PolicyHistoryResponse:
    """Lịch sử các phiên bản chính sách của trẻ (phân trang)."""
    get_authorized_child(db, user, child_id, write=False)

    total = int(
        db.execute(
            select(func.count(Policy.id)).where(Policy.child_id == child_id)
        ).scalar()
        or 0
    )
    rows = (
        db.execute(
            select(Policy)
            .where(Policy.child_id == child_id)
            .order_by(Policy.version.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return PolicyHistoryResponse(
        items=[_policy_to_out(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.put("/children/{child_id}", response_model=PolicyOut)
def update_child_policy_put(
    child_id: int,
    payload: PolicyUpdateRequest,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> PolicyOut:
    """Cập nhật chính sách mới: tự tăng version, ký HMAC-SHA256 và ghi audit_logs."""
    child = get_authorized_child(db, user, child_id, write=True)
    new_policy = _create_new_policy_version(
        db=db,
        child=child,
        rules=payload.rules.model_dump(),
        actor=user,
        ip_address=get_client_ip(request),
        action="policy.update",
        note=payload.note,
    )
    return _policy_to_out(new_policy)


@router.post("/children/{child_id}", response_model=PolicyOut, status_code=status.HTTP_201_CREATED)
def update_child_policy_post(
    child_id: int,
    payload: PolicyUpdateRequest,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> PolicyOut:
    """Alias POST tạo phiên bản chính sách mới (tiện cho HTML form/HTMX)."""
    child = get_authorized_child(db, user, child_id, write=True)
    new_policy = _create_new_policy_version(
        db=db,
        child=child,
        rules=payload.rules.model_dump(),
        actor=user,
        ip_address=get_client_ip(request),
        action="policy.update",
        note=payload.note,
    )
    return _policy_to_out(new_policy)


@router.post("/children/{child_id}/reset", response_model=PolicyOut)
def reset_child_policy(
    child_id: int,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> PolicyOut:
    """Đặt lại chính sách mặc định theo nhóm tuổi của trẻ (tự tăng version & ghi audit)."""
    child = get_authorized_child(db, user, child_id, write=True)
    rules = default_policy_rules(age_group=child.age_group)
    new_policy = _create_new_policy_version(
        db=db,
        child=child,
        rules=rules,
        actor=user,
        ip_address=get_client_ip(request),
        action="policy.reset",
    )
    return _policy_to_out(new_policy)


@router.delete("/children/{child_id}/versions/{version}")
def delete_old_policy_version(
    child_id: int,
    version: int,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, int | bool]:
    """Xóa một phiên bản lịch sử chính sách không còn active."""
    child = get_authorized_child(db, user, child_id, write=True)
    policy = db.execute(
        select(Policy).where(Policy.child_id == child.id, Policy.version == version)
    ).scalar_one_or_none()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy phiên bản chính sách.",
        )
    if policy.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Không thể xóa phiên bản chính sách đang áp dụng.",
        )

    old_snapshot = {"version": policy.version, "rules": json.loads(policy.rules_json)}
    policy_id = policy.id
    db.delete(policy)
    db.commit()

    write_audit_log(
        db,
        action="policy.version_deleted",
        target_type="policy",
        target_id=str(policy_id),
        actor=user,
        child_id=child.id,
        ip_address=get_client_ip(request),
        old_value=old_snapshot,
        new_value=None,
    )
    return {"deleted": True, "version": version}


def _query_domain_categories(
    db: Session,
    category: str | None,
    nt6_only: bool,
    doh_only: bool,
    page: int,
    page_size: int,
) -> dict:
    base_stmt = select(DomainCategory)
    count_stmt = select(func.count(DomainCategory.id))

    if category and category.strip():
        cat = category.strip().lower()
        base_stmt = base_stmt.where(DomainCategory.category == cat)
        count_stmt = count_stmt.where(DomainCategory.category == cat)
    if nt6_only:
        base_stmt = base_stmt.where(DomainCategory.is_nt6_exempt.is_(True))
        count_stmt = count_stmt.where(DomainCategory.is_nt6_exempt.is_(True))
    if doh_only:
        base_stmt = base_stmt.where(DomainCategory.is_doh_endpoint.is_(True))
        count_stmt = count_stmt.where(DomainCategory.is_doh_endpoint.is_(True))

    total = int(db.execute(count_stmt).scalar() or 0)
    rows = (
        db.execute(
            base_stmt.order_by(DomainCategory.category.asc(), DomainCategory.domain.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "domain": r.domain,
                "category": r.category,
                "is_nt6_exempt": r.is_nt6_exempt,
                "is_doh_endpoint": r.is_doh_endpoint,
            }
            for r in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/domain-categories")
def list_domain_categories(
    category: str | None = Query(default=None),
    nt6_only: bool = Query(default=False),
    doh_only: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Tra cứu danh mục phân loại 6 nhóm tên miền, cờ NT6 và điểm cuối DoH."""
    return _query_domain_categories(db, category, nt6_only, doh_only, page, page_size)


@router.get("/device/domain-categories")
def list_device_domain_categories(
    category: str | None = Query(default=None),
    nt6_only: bool = Query(default=False),
    doh_only: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=500, ge=1, le=500),
    _device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> dict:
    """Endpoint cho Agent đồng bộ bảng phân loại tên miền về cache cục bộ."""
    return _query_domain_categories(db, category, nt6_only, doh_only, page, page_size)
