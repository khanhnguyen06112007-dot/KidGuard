"""Router /heartbeat: nhịp tim 60s giữa Agent và Server (mục 2.3)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Child, Command, Device
from server.routes.policy import get_or_create_active_policy
from server.schemas import HeartbeatRequest, HeartbeatResponse, PendingCommandOut
from server.security import _ensure_utc, get_client_ip, get_current_device
from shared.constants import HEARTBEAT_INTERVAL_SEC

router = APIRouter(prefix="/heartbeat", tags=["heartbeat"])


def _safe_load_payload(raw: str) -> dict:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


@router.post("", response_model=HeartbeatResponse)
def process_heartbeat(
    payload: HeartbeatRequest,
    request: Request,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    """Nhận trạng thái/quota/policy_version từ Agent, trả phiên bản mới và lệnh chờ."""
    now_utc = datetime.now(timezone.utc)
    child = db.execute(select(Child).where(Child.id == device.child_id)).scalar_one_or_none()
    if child is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy hồ sơ trẻ gắn với thiết bị.",
        )

    device.last_heartbeat = now_utc
    device.policy_version = payload.policy_version
    db.add(device)

    active_policy = get_or_create_active_policy(
        db, child, actor=None, ip_address=get_client_ip(request)
    )

    pending_rows = (
        db.execute(
            select(Command)
            .where(Command.device_id == device.id, Command.status == "pending")
            .order_by(Command.created_at.asc(), Command.id.asc())
        )
        .scalars()
        .all()
    )

    pending_out: list[PendingCommandOut] = []
    for cmd in pending_rows:
        cmd.status = "delivered"
        cmd.delivered_at = now_utc
        db.add(cmd)
        pending_out.append(
            PendingCommandOut(
                id=cmd.id,
                command_type=cmd.command_type,
                payload=_safe_load_payload(cmd.payload_json),
                created_at=cmd.created_at,
            )
        )

    db.commit()

    clock_skew_sec: int | None = None
    if payload.client_time is not None:
        client_utc = _ensure_utc(payload.client_time)
        if client_utc is not None:
            clock_skew_sec = int((client_utc - now_utc).total_seconds())

    return HeartbeatResponse(
        device_id=device.id,
        server_time=now_utc,
        latest_policy_version=active_policy.version,
        policy_outdated=(payload.policy_version != active_policy.version),
        heartbeat_interval_sec=HEARTBEAT_INTERVAL_SEC,
        clock_skew_sec=clock_skew_sec,
        pending_commands=pending_out,
    )
