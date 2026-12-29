"""Router /requests/*: tạo và duyệt yêu cầu 'Xin thêm giờ' & 'Báo chặn nhầm' (NT3)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Child, ChildRequest, Command, Device, User
from server.routes.policy import _create_new_policy_version, get_or_create_active_policy
from server.schemas import (
    ChildRequestCreate,
    ChildRequestListResponse,
    ChildRequestOut,
    ChildRequestReview,
)
from server.security import (
    get_authorized_child,
    get_authorized_request,
    get_client_ip,
    get_current_device,
    require_any_role,
    require_parent_or_admin,
    scope_child_owned_query,
    write_audit_log,
)
from server.ws_manager import ws_manager

router = APIRouter(prefix="/requests", tags=["requests"])


@router.post("", response_model=ChildRequestOut, status_code=status.HTTP_201_CREATED)
def create_child_request(
    payload: ChildRequestCreate,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> ChildRequestOut:
    """Trẻ gửi yêu cầu 'Xin thêm giờ' hoặc 'Con nghĩ trang này bị chặn nhầm' (NT3)."""
    req_obj = ChildRequest(
        child_id=device.child_id,
        device_id=device.id,
        request_type=payload.request_type,
        subject=payload.subject,
        requested_minutes=payload.requested_minutes,
        reason=payload.reason,
        status="pending",
    )
    db.add(req_obj)
    db.commit()
    db.refresh(req_obj)
    return ChildRequestOut.model_validate(req_obj)


@router.get("/device", response_model=ChildRequestListResponse)
def list_device_requests(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> ChildRequestListResponse:
    """Agent/Tray UI đọc danh sách yêu cầu và phản hồi của phụ huynh (NT3)."""
    total = int(
        db.execute(
            select(func.count(ChildRequest.id)).where(
                ChildRequest.child_id == device.child_id
            )
        ).scalar()
        or 0
    )
    rows = (
        db.execute(
            select(ChildRequest)
            .where(ChildRequest.child_id == device.child_id)
            .order_by(ChildRequest.created_at.desc(), ChildRequest.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return ChildRequestListResponse(
        items=[ChildRequestOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("", response_model=ChildRequestListResponse)
def list_requests(
    child_id: int | None = Query(default=None),
    req_status: str | None = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> ChildRequestListResponse:
    """Xem danh sách yêu cầu của trẻ (lọc quyền sở hữu ở tầng SQL)."""
    if child_id is not None:
        get_authorized_child(db, user, child_id, write=False)

    base_stmt = scope_child_owned_query(
        select(ChildRequest), ChildRequest, user, child_id=child_id, write=False
    )
    count_stmt = scope_child_owned_query(
        select(func.count(ChildRequest.id)), ChildRequest, user, child_id=child_id, write=False
    )
    if req_status and req_status.strip():
        st = req_status.strip()
        base_stmt = base_stmt.where(ChildRequest.status == st)
        count_stmt = count_stmt.where(ChildRequest.status == st)

    total = int(db.execute(count_stmt).scalar() or 0)
    rows = (
        db.execute(
            base_stmt.order_by(ChildRequest.created_at.desc(), ChildRequest.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return ChildRequestListResponse(
        items=[ChildRequestOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/{request_id}/review", response_model=ChildRequestOut)
async def review_request(
    request_id: int,
    payload: ChildRequestReview,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> ChildRequestOut:
    """Phụ huynh duyệt/từ chối yêu cầu của trẻ; tự động đẩy lệnh add_15m hoặc cập nhật policy."""
    req_obj = get_authorized_request(db, user, request_id, write=True)
    if req_obj.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Yêu cầu này đã được xử lý trước đó.",
        )

    now_utc = datetime.now(timezone.utc)
    client_ip = get_client_ip(request)
    old_status = req_obj.status

    req_obj.status = payload.decision
    req_obj.parent_note = payload.parent_note.strip()
    req_obj.reviewed_by_user_id = user.id
    req_obj.reviewed_at = now_utc
    db.add(req_obj)
    db.commit()
    db.refresh(req_obj)

    if payload.decision == "approved":
        if req_obj.request_type == "extra_time" and req_obj.device_id:
            minutes = payload.grant_minutes or req_obj.requested_minutes or 15
            cmd_payload = {"minutes": minutes, "request_id": req_obj.id}
            cmd = Command(
                device_id=req_obj.device_id,
                child_id=req_obj.child_id,
                issued_by_user_id=user.id,
                command_type="add_15m",
                payload_json=json.dumps(cmd_payload, sort_keys=True, separators=(",", ":")),
                status="pending",
            )
            db.add(cmd)
            db.commit()
            db.refresh(cmd)

            frame = {
                "type": "command",
                "command_id": cmd.id,
                "command_type": cmd.command_type,
                "payload": cmd_payload,
                "created_at": cmd.created_at.isoformat(),
            }
            if await ws_manager.send_command(req_obj.device_id, frame):
                cmd.status = "delivered"
                cmd.delivered_at = datetime.now(timezone.utc)
                db.add(cmd)
                db.commit()

        elif (
            req_obj.request_type == "false_positive"
            and payload.auto_allow
            and req_obj.subject
        ):
            child = db.execute(
                select(Child).where(Child.id == req_obj.child_id)
            ).scalar_one_or_none()
            if child is not None:
                active = get_or_create_active_policy(db, child, actor=user, ip_address=client_ip)
                rules = json.loads(active.rules_json)
                subj = req_obj.subject.strip()
                subj_low = subj.lower()
                is_app = subj_low.endswith((".exe", ".msi", ".bat", ".cmd", ".lnk")) or ("." not in subj_low)
                if not is_app:
                    dom_rules = rules.setdefault("domain_rules", {})
                    orig_blocked = list(dom_rules.get("blocked_domains", []))
                    new_blocked = [d for d in orig_blocked if str(d).strip().lower() != subj_low]
                    removed_block = len(new_blocked) != len(orig_blocked)
                    dom_rules["blocked_domains"] = new_blocked
                    allowed = list(dom_rules.get("allowed_domains", []))
                    added_allow = not any(str(d).strip().lower() == subj_low for d in allowed)
                    if added_allow:
                        allowed.append(subj_low)
                        dom_rules["allowed_domains"] = allowed
                    if removed_block or added_allow:
                        _create_new_policy_version(
                            db=db,
                            child=child,
                            rules=rules,
                            actor=user,
                            ip_address=client_ip,
                            action="policy.allow_from_request",
                            note=f"Duyệt chặn nhầm #{req_obj.id}: {subj}",
                        )
                else:
                    app_rules = rules.setdefault("app_rules", {})
                    orig_blocked = list(app_rules.get("blocked_apps", []))
                    new_blocked = [
                        it
                        for it in orig_blocked
                        if str((it.get("name") if isinstance(it, dict) else it) or "").strip().lower() != subj_low
                    ]
                    removed_block = len(new_blocked) != len(orig_blocked)
                    app_rules["blocked_apps"] = new_blocked
                    allowed_apps = list(app_rules.get("allowed_apps", []))
                    added_allow = not any(
                        str((it.get("name") if isinstance(it, dict) else it) or "").strip().lower() == subj_low
                        for it in allowed_apps
                    )
                    if added_allow:
                        allowed_apps.append(
                            {"name": subj, "sha256": None, "reason": "Phụ huynh cho phép"}
                        )
                        app_rules["allowed_apps"] = allowed_apps
                    if removed_block or added_allow:
                        _create_new_policy_version(
                            db=db,
                            child=child,
                            rules=rules,
                            actor=user,
                            ip_address=client_ip,
                            action="policy.allow_from_request",
                            note=f"Duyệt chặn nhầm #{req_obj.id}: {subj}",
                        )

    write_audit_log(
        db,
        action=f"request.{payload.decision}",
        target_type="request",
        target_id=str(req_obj.id),
        actor=user,
        child_id=req_obj.child_id,
        ip_address=client_ip,
        old_value={"status": old_status},
        new_value={
            "status": req_obj.status,
            "parent_note": req_obj.parent_note,
            "request_type": req_obj.request_type,
            "subject": req_obj.subject,
        },
    )
    return ChildRequestOut.model_validate(req_obj)
