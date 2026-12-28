"""Router /enroll/*: ghép đôi thiết bị mã 8 ký tự (10 phút), refresh token & thu hồi thiết bị."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.config import get_settings
from server.database import get_db
from server.models import Child, Device, EnrollmentCode, User
from server.schemas import (
    DeviceOut,
    EnrollDeviceRequest,
    EnrollDeviceResponse,
    EnrollmentCodeCreateRequest,
    EnrollmentCodeOut,
    RefreshTokenRequest,
    RefreshTokenResponse,
    RevokedDevicesOut,
)
from server.security import (
    SecurityConfigError,
    _ensure_utc,
    encrypt_json_field,
    enforce_ip_rate_limit,
    generate_enrollment_code,
    generate_refresh_token,
    get_authorized_child,
    get_authorized_device,
    get_client_ip,
    get_current_device,
    hash_secret_sha256,
    issue_device_access_token,
    list_authorized_devices,
    require_any_role,
    require_parent_or_admin,
    scope_children_query,
    verify_secret_sha256,
    write_audit_log,
)

router = APIRouter(prefix="/enroll", tags=["enroll"])


@router.post(
    "/code",
    response_model=EnrollmentCodeOut,
    status_code=status.HTTP_201_CREATED,
)
def create_enrollment_code(
    payload: EnrollmentCodeCreateRequest,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> EnrollmentCodeOut:
    """Phụ huynh tạo mã ghép đôi 8 ký tự (hạn 10 phút — điểm đồng ý Nghị định 13/2023)."""
    child = get_authorized_child(db, user, payload.child_id, write=True)
    settings = get_settings()
    now_utc = datetime.now(timezone.utc)
    client_ip = get_client_ip(request)

    code_value = ""
    for _ in range(10):
        candidate = generate_enrollment_code(8)
        exists = db.execute(
            select(EnrollmentCode.id).where(EnrollmentCode.code == candidate)
        ).scalar_one_or_none()
        if exists is None:
            code_value = candidate
            break
    if not code_value:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể sinh mã ghép đôi duy nhất. Vui lòng thử lại.",
        )

    entry = EnrollmentCode(
        code=code_value,
        parent_id=user.id,
        child_id=child.id,
        consent_ip=client_ip,
        expires_at=now_utc + timedelta(minutes=settings.enrollment_code_ttl_minutes),
        used=False,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    expires_at_utc = _ensure_utc(entry.expires_at) or (
        now_utc + timedelta(minutes=settings.enrollment_code_ttl_minutes)
    )

    write_audit_log(
        db,
        action="enrollment.code_created",
        target_type="enrollment_code",
        target_id=str(entry.id),
        actor=user,
        child_id=child.id,
        ip_address=client_ip,
        new_value={"expires_at": expires_at_utc.isoformat()},
    )
    return EnrollmentCodeOut(
        code=entry.code,
        child_id=entry.child_id,
        expires_at=expires_at_utc,
        consent_ip=entry.consent_ip,
        used=entry.used,
    )


@router.post("", response_model=EnrollDeviceResponse, status_code=status.HTTP_201_CREATED)
def enroll_device(
    payload: EnrollDeviceRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> EnrollDeviceResponse:
    """Agent gửi mã ghép 8 ký tự kèm device_fingerprint để nhận device_id và cặp token."""
    client_ip = get_client_ip(request)
    enforce_ip_rate_limit(client_ip, scope="enroll", limit=15, window_sec=60.0)

    normalized_code = payload.code.strip().upper()
    now_utc = datetime.now(timezone.utc)

    code_entry = db.execute(
        select(EnrollmentCode).where(EnrollmentCode.code == normalized_code)
    ).scalar_one_or_none()

    if code_entry is None or code_entry.used:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép đôi không hợp lệ hoặc đã được sử dụng.",
        )

    expires_at = _ensure_utc(code_entry.expires_at)
    if expires_at is None or expires_at <= now_utc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép đôi đã hết hạn (quá 10 phút).",
        )

    device_secret = secrets.token_urlsafe(32)
    refresh_token = generate_refresh_token()

    encrypted_metadata: str | None = None
    if payload.os_info:
        try:
            encrypted_metadata = encrypt_json_field(
                payload.os_info,
                aad=f"child:{code_entry.child_id}".encode("utf-8"),
            )
        except SecurityConfigError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Chưa cấu hình AES_GCM_KEY_B64 để mã hóa thông tin thiết bị.",
            )

    fp = payload.device_fingerprint.strip()
    if fp:
        existing_same_fp = (
            db.execute(
                select(Device).where(
                    Device.child_id == code_entry.child_id,
                    Device.device_fingerprint == fp,
                    Device.revoked.is_(False),
                )
            )
            .scalars()
            .all()
        )
        for old_dev in existing_same_fp:
            old_dev.revoked = True
            old_dev.revoked_at = now_utc
            db.add(old_dev)

    device = Device(
        child_id=code_entry.child_id,
        name=payload.device_name.strip() or "Windows PC",
        device_fingerprint=fp,
        secret_hash=hash_secret_sha256(device_secret),
        refresh_token_hash=hash_secret_sha256(refresh_token),
        encrypted_metadata=encrypted_metadata,
        policy_version=0,
        last_heartbeat=now_utc,
        revoked=False,
    )
    db.add(device)
    db.flush()

    try:
        access_token, expires_in = issue_device_access_token(device, now=now_utc)
    except SecurityConfigError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Máy chủ chưa cấu hình JWT_SECRET_KEY.",
        ) from exc

    code_entry.used = True
    code_entry.used_at = now_utc
    code_entry.used_by_device_id = device.id
    db.add(code_entry)
    db.commit()
    db.refresh(device)

    write_audit_log(
        db,
        action="device.enrolled",
        target_type="device",
        target_id=device.id,
        child_id=device.child_id,
        ip_address=client_ip,
        new_value={
            "device_id": device.id,
            "device_name": device.name,
            "consent_ip": code_entry.consent_ip,
        },
    )

    return EnrollDeviceResponse(
        device_id=device.id,
        child_id=device.child_id,
        device_name=device.name,
        access_token=access_token,
        expires_in=expires_in,
        refresh_token=refresh_token,
        policy_version=device.policy_version,
    )


@router.post("/refresh", response_model=RefreshTokenResponse)
def refresh_device_token(
    payload: RefreshTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> RefreshTokenResponse:
    """Đổi refresh token lấy access token mới (15 phút) và rotate refresh token."""
    client_ip = get_client_ip(request)
    enforce_ip_rate_limit(client_ip, scope="enroll_refresh", limit=30, window_sec=60.0)

    device = db.execute(
        select(Device).where(Device.id == payload.device_id.strip())
    ).scalar_one_or_none()
    if (
        device is None
        or device.revoked
        or not device.refresh_token_hash
        or not verify_secret_sha256(payload.refresh_token, device.refresh_token_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token không hợp lệ hoặc thiết bị đã bị thu hồi.",
        )

    new_refresh = generate_refresh_token()
    try:
        access_token, expires_in = issue_device_access_token(device)
    except SecurityConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Máy chủ chưa cấu hình JWT_SECRET_KEY.",
        ) from exc

    device.refresh_token_hash = hash_secret_sha256(new_refresh)
    db.add(device)
    db.commit()

    return RefreshTokenResponse(
        device_id=device.id,
        access_token=access_token,
        expires_in=expires_in,
        refresh_token=new_refresh,
    )


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(
    child_id: int | None = Query(default=None),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> list[DeviceOut]:
    """Liệt kê thiết bị trong phạm vi quyền sở hữu (chống IDOR tầng SQL)."""
    devices = list_authorized_devices(db, user, child_id=child_id)
    return [DeviceOut.model_validate(d) for d in devices]


def _revoke_device_internal(
    device_id: str,
    request: Request,
    user: User,
    db: Session,
) -> DeviceOut:
    device = get_authorized_device(db, user, device_id, write=True)
    old_revoked = device.revoked
    device.revoked = True
    device.revoked_at = datetime.now(timezone.utc)
    device.refresh_token_hash = None
    db.add(device)
    db.commit()
    db.refresh(device)

    write_audit_log(
        db,
        action="device.revoked",
        target_type="device",
        target_id=device.id,
        actor=user,
        child_id=device.child_id,
        ip_address=get_client_ip(request),
        old_value={"revoked": old_revoked},
        new_value={"revoked": True},
    )
    return DeviceOut.model_validate(device)


@router.post("/devices/{device_id}/revoke", response_model=DeviceOut)
def revoke_device_post(
    device_id: str,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Gỡ và đưa thiết bị vào danh sách thu hồi (revocation list)."""
    return _revoke_device_internal(device_id, request, user, db)


@router.delete("/devices/{device_id}", response_model=DeviceOut)
def revoke_device_delete(
    device_id: str,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Alias DELETE để gỡ và thu hồi thiết bị."""
    return _revoke_device_internal(device_id, request, user, db)


@router.get("/revoked", response_model=RevokedDevicesOut)
def list_revoked_devices(
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> RevokedDevicesOut:
    """Danh sách mã thiết bị đã thu hồi trong phạm vi quyền sở hữu."""
    stmt = scope_children_query(
        select(Device.id)
        .join(Child, Device.child_id == Child.id)
        .where(Device.revoked.is_(True)),
        user,
        write=False,
    )
    ids = list(db.execute(stmt).scalars().all())
    return RevokedDevicesOut(revoked_device_ids=ids)


@router.get("/device-me", response_model=DeviceOut)
def device_me(device: Device = Depends(get_current_device)) -> DeviceOut:
    """Endpoint để Agent kiểm tra tính hợp lệ của access token và trạng thái thu hồi."""
    return DeviceOut.model_validate(device)
