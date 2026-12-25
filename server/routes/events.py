"""Router /events và DELETE /children/{child_id}/data (F3, NT2, chống trùng idempotency)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import ChildRequest, Command, Device, Event, Policy, User
from server.schemas import (
    EventBatchRequest,
    EventBatchResponse,
    EventListResponse,
    EventOut,
    WipeChildDataResponse,
)
from server.security import (
    _ensure_utc,
    get_authorized_child,
    get_client_ip,
    get_current_device,
    require_any_role,
    require_parent_or_admin,
    scope_child_owned_query,
    write_audit_log,
)
from server.ws_manager import ws_manager

router = APIRouter(tags=["events"])


@router.post("/events", response_model=EventBatchResponse)
def ingest_events(
    payload: EventBatchRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> EventBatchResponse:
    """Nhận lô sự kiện chuẩn 7 trường F3 từ Agent, lọc trùng idempotency_key."""
    for item in payload.events:
        if item.device_id is not None and item.device_id != device.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Không được gửi sự kiện mạo danh device_id khác.",
            )
        if item.child_id is not None and item.child_id != device.child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Không được gửi sự kiện mạo danh child_id khác.",
            )

    batch_keys = [item.idempotency_key for item in payload.events]
    existing_keys = set(
        db.execute(
            select(Event.idempotency_key).where(Event.idempotency_key.in_(batch_keys))
        )
        .scalars()
        .all()
    )

    candidate_policy_ids = {item.policy_id for item in payload.events if item.policy_id is not None}
    valid_policy_ids: set[int] = set()
    if candidate_policy_ids:
        valid_policy_ids = set(
            db.execute(
                select(Policy.id).where(
                    Policy.child_id == device.child_id,
                    Policy.id.in_(candidate_policy_ids),
                )
            )
            .scalars()
            .all()
        )

    seen_in_batch: set[str] = set()
    new_rows: list[Event] = []
    duplicates = 0

    for item in payload.events:
        if item.idempotency_key in existing_keys or item.idempotency_key in seen_in_batch:
            duplicates += 1
            continue
        seen_in_batch.add(item.idempotency_key)
        resolved_policy_id = item.policy_id if item.policy_id in valid_policy_ids else None
        new_rows.append(
            Event(
                idempotency_key=item.idempotency_key,
                ts=_ensure_utc(item.ts) or datetime.now(timezone.utc),
                device_id=device.id,
                child_id=device.child_id,
                type=item.type,
                subject=item.subject,
                duration_sec=item.duration_sec,
                policy_id=resolved_policy_id,
            )
        )

    if new_rows:
        db.add_all(new_rows)
        db.commit()

    return EventBatchResponse(
        accepted=len(new_rows),
        duplicates_skipped=duplicates,
        total_received=len(payload.events),
    )


@router.get("/events", response_model=EventListResponse)
def list_events(
    child_id: int | None = Query(default=None),
    event_type: str | None = Query(default=None, alias="type"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> EventListResponse:
    """Xem danh sách sự kiện theo quyền sở hữu tầng SQL (mở cho parent, child-view, admin)."""
    if child_id is not None:
        get_authorized_child(db, user, child_id, write=False)

    base_stmt = scope_child_owned_query(
        select(Event), Event, user, child_id=child_id, write=False
    )
    count_stmt = scope_child_owned_query(
        select(func.count(Event.id)), Event, user, child_id=child_id, write=False
    )

    if event_type and event_type.strip():
        clean_type = event_type.strip()
        base_stmt = base_stmt.where(Event.type == clean_type)
        count_stmt = count_stmt.where(Event.type == clean_type)

    total = int(db.execute(count_stmt).scalar() or 0)
    rows = (
        db.execute(
            base_stmt.order_by(Event.ts.desc(), Event.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return EventListResponse(
        items=[EventOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.delete("/children/{child_id}/data", response_model=WipeChildDataResponse)
async def wipe_child_data(
    child_id: int,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> WipeChildDataResponse:
    """Nút 'Xóa toàn bộ dữ liệu của con tôi': xóa trên server và đẩy lệnh wipe xuống Agent."""
    child = get_authorized_child(db, user, child_id, write=True)
    now_utc = datetime.now(timezone.utc)

    del_events = db.execute(delete(Event).where(Event.child_id == child.id)).rowcount or 0
    del_requests = (
        db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id)).rowcount or 0
    )
    del_commands = (
        db.execute(delete(Command).where(Command.child_id == child.id)).rowcount or 0
    )
    child.notes_enc = None
    db.add(child)

    active_devices = (
        db.execute(
            select(Device).where(Device.child_id == child.id, Device.revoked.is_(False))
        )
        .scalars()
        .all()
    )
    wipe_dict = {"reason": "parent_requested_wipe", "requested_at": now_utc.isoformat()}
    wipe_payload = json.dumps(wipe_dict, sort_keys=True, separators=(",", ":"))
    device_ids: list[str] = []
    wipe_cmds: list[Command] = []
    for dev in active_devices:
        cmd = Command(
            device_id=dev.id,
            child_id=child.id,
            issued_by_user_id=user.id,
            command_type="wipe_local_data",
            payload_json=wipe_payload,
            status="pending",
        )
        db.add(cmd)
        wipe_cmds.append(cmd)
        device_ids.append(dev.id)

    db.commit()

    # Đẩy ngay qua WebSocket nếu thiết bị đang online (< 5s)
    for cmd in wipe_cmds:
        db.refresh(cmd)
        frame = {
            "type": "command",
            "command_id": cmd.id,
            "command_type": cmd.command_type,
            "payload": wipe_dict,
            "created_at": cmd.created_at.isoformat(),
        }
        if await ws_manager.send_command(cmd.device_id, frame):
            cmd.status = "delivered"
            cmd.delivered_at = datetime.now(timezone.utc)
            db.add(cmd)
    if wipe_cmds:
        db.commit()

    write_audit_log(
        db,
        action="child.data_wiped",
        target_type="child",
        target_id=str(child.id),
        actor=user,
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={
            "deleted_events": del_events,
            "deleted_requests": del_requests,
            "deleted_commands": del_commands,
            "queued_wipe_commands": len(device_ids),
            "device_ids": device_ids,
        },
    )

    return WipeChildDataResponse(
        child_id=child.id,
        deleted_events=del_events,
        deleted_requests=del_requests,
        deleted_commands=del_commands,
        queued_wipe_commands=len(device_ids),
        device_ids=device_ids,
    )
