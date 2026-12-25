"""Router /commands và WebSocket /ws/agent/{device_id} (đẩy lệnh khẩn < 5 giây)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Command, Device, User
from server.schemas import CommandAckRequest, CommandCreateRequest, CommandListResponse, CommandOut
from server.security import (
    SecurityConfigError,
    get_authorized_child,
    get_authorized_device,
    get_client_ip,
    get_current_device,
    require_any_role,
    require_parent_or_admin,
    scope_child_owned_query,
    verify_device_access_token,
    write_audit_log,
)
from server.ws_manager import ws_manager

router = APIRouter(tags=["commands"])


def _safe_load_payload(raw: str) -> dict:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _command_to_out(cmd: Command, delivered_realtime: bool = False) -> CommandOut:
    return CommandOut(
        id=cmd.id,
        device_id=cmd.device_id,
        child_id=cmd.child_id,
        issued_by_user_id=cmd.issued_by_user_id,
        command_type=cmd.command_type,
        payload=_safe_load_payload(cmd.payload_json),
        status=cmd.status,
        delivered_realtime=delivered_realtime,
        created_at=cmd.created_at,
        delivered_at=cmd.delivered_at,
        executed_at=cmd.executed_at,
    )


def _extract_ws_token(websocket: WebSocket) -> str | None:
    auth_header = websocket.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok
    query_tok = websocket.query_params.get("token", "").strip()
    return query_tok or None


@router.websocket("/ws/agent/{device_id}")
async def agent_websocket(
    websocket: WebSocket,
    device_id: str,
    db: Session = Depends(get_db),
) -> None:
    """Kênh WebSocket thời gian thực đẩy lệnh khẩn (< 5s) tới Agent và nhận ACK."""
    token = _extract_ws_token(websocket)
    if not token:
        await websocket.close(code=1008, reason="Missing access token")
        return

    try:
        payload = verify_device_access_token(token)
    except (ValueError, SecurityConfigError):
        await websocket.close(code=1008, reason="Invalid or expired access token")
        return

    if str(payload.get("sub")) != device_id:
        await websocket.close(code=1008, reason="Token device mismatch")
        return

    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if device is None or device.revoked:
        await websocket.close(code=1008, reason="Device not found or revoked")
        return

    await ws_manager.connect(device_id, websocket)
    now_utc = datetime.now(timezone.utc)
    device.last_heartbeat = now_utc
    db.add(device)
    db.commit()

    await websocket.send_json(
        {
            "type": "connected",
            "device_id": device_id,
            "server_time": now_utc.isoformat(),
        }
    )

    # Đẩy ngay các lệnh còn đang chờ trong DB
    pending_rows = (
        db.execute(
            select(Command)
            .where(Command.device_id == device_id, Command.status == "pending")
            .order_by(Command.created_at.asc(), Command.id.asc())
        )
        .scalars()
        .all()
    )
    for cmd in pending_rows:
        frame = {
            "type": "command",
            "command_id": cmd.id,
            "command_type": cmd.command_type,
            "payload": _safe_load_payload(cmd.payload_json),
            "created_at": cmd.created_at.isoformat(),
        }
        sent = await ws_manager.send_command(device_id, frame)
        if sent:
            cmd.status = "delivered"
            cmd.delivered_at = datetime.now(timezone.utc)
            db.add(cmd)
    if pending_rows:
        db.commit()

    try:
        while True:
            msg = await websocket.receive_json()
            if not isinstance(msg, dict):
                continue
            msg_type = msg.get("type")
            if msg_type == "ping":
                await websocket.send_json(
                    {"type": "pong", "server_time": datetime.now(timezone.utc).isoformat()}
                )
            elif msg_type == "command_ack":
                cmd_id = msg.get("command_id")
                ack_status = msg.get("status")
                if isinstance(cmd_id, int) and ack_status in ("executed", "failed"):
                    cmd = db.execute(
                        select(Command).where(
                            Command.id == cmd_id,
                            Command.device_id == device_id,
                        )
                    ).scalar_one_or_none()
                    if cmd is not None:
                        cmd.status = ack_status
                        cmd.executed_at = datetime.now(timezone.utc)
                        db.add(cmd)
                        db.commit()
    except WebSocketDisconnect:
        pass
    finally:
        await ws_manager.disconnect(device_id, websocket)


@router.post("/commands", response_model=CommandOut, status_code=status.HTTP_201_CREATED)
async def issue_command(
    payload: CommandCreateRequest,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> CommandOut:
    """Phụ huynh gửi lệnh khẩn tới thiết bị (đẩy ngay qua WebSocket, dự phòng qua heartbeat)."""
    device = get_authorized_device(db, user, payload.device_id, write=True)
    if device.revoked:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Không thể gửi lệnh tới thiết bị đã bị thu hồi.",
        )

    cmd_payload = dict(payload.payload or {})
    if payload.command_type == "add_15m" and "minutes" not in cmd_payload:
        cmd_payload["minutes"] = 15

    cmd = Command(
        device_id=device.id,
        child_id=device.child_id,
        issued_by_user_id=user.id,
        command_type=payload.command_type,
        payload_json=json.dumps(cmd_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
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
    delivered_rt = await ws_manager.send_command(device.id, frame)
    if delivered_rt:
        cmd.status = "delivered"
        cmd.delivered_at = datetime.now(timezone.utc)
        db.add(cmd)
        db.commit()
        db.refresh(cmd)

    write_audit_log(
        db,
        action=f"command.{cmd.command_type}",
        target_type="command",
        target_id=str(cmd.id),
        actor=user,
        child_id=device.child_id,
        ip_address=get_client_ip(request),
        new_value={
            "device_id": device.id,
            "command_type": cmd.command_type,
            "payload": cmd_payload,
            "delivered_realtime": delivered_rt,
        },
    )
    return _command_to_out(cmd, delivered_realtime=delivered_rt)


@router.get("/commands", response_model=CommandListResponse)
def list_commands(
    child_id: int | None = Query(default=None),
    device_id: str | None = Query(default=None),
    cmd_status: str | None = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> CommandListResponse:
    """Xem lịch sử lệnh khẩn (lọc quyền sở hữu ở tầng SQL)."""
    if child_id is not None:
        get_authorized_child(db, user, child_id, write=False)

    base_stmt = scope_child_owned_query(
        select(Command), Command, user, child_id=child_id, write=False
    )
    count_stmt = scope_child_owned_query(
        select(func.count(Command.id)), Command, user, child_id=child_id, write=False
    )
    if device_id and device_id.strip():
        d_id = device_id.strip()
        base_stmt = base_stmt.where(Command.device_id == d_id)
        count_stmt = count_stmt.where(Command.device_id == d_id)
    if cmd_status and cmd_status.strip():
        st = cmd_status.strip()
        base_stmt = base_stmt.where(Command.status == st)
        count_stmt = count_stmt.where(Command.status == st)

    total = int(db.execute(count_stmt).scalar() or 0)
    rows = (
        db.execute(
            base_stmt.order_by(Command.created_at.desc(), Command.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return CommandListResponse(
        items=[_command_to_out(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/commands/{command_id}/ack", response_model=CommandOut)
def acknowledge_command(
    command_id: int,
    payload: CommandAckRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> CommandOut:
    """Agent xác nhận đã thực thi hoặc thất bại lệnh khẩn."""
    cmd = db.execute(select(Command).where(Command.id == command_id)).scalar_one_or_none()
    if cmd is None or cmd.device_id != device.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền cập nhật trạng thái lệnh này.",
        )
    cmd.status = payload.status
    cmd.executed_at = datetime.now(timezone.utc)
    db.add(cmd)
    db.commit()
    db.refresh(cmd)
    return _command_to_out(cmd)
