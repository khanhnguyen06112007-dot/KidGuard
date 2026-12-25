"""Pydantic v2 schemas cho API OGK-Server."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


# --- Auth & Users ---


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)
    full_name: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class AuthResponse(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class ChildCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    age_group: str = Field(default="6-11", max_length=20)
    notes: str | None = Field(default=None, max_length=1000)


class ChildOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    parent_id: int
    child_user_id: int | None
    name: str
    age_group: str
    created_at: datetime


class ChildAccountCreateRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)
    full_name: str = Field(default="", max_length=120)


# --- Enrollment & Devices ---


class EnrollmentCodeCreateRequest(BaseModel):
    child_id: int


class EnrollmentCodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    code: str
    child_id: int
    expires_at: datetime
    consent_ip: str
    used: bool


class EnrollDeviceRequest(BaseModel):
    code: str = Field(min_length=8, max_length=16)
    device_fingerprint: str = Field(min_length=4, max_length=128)
    device_name: str = Field(default="Windows PC", max_length=120)
    os_info: dict[str, Any] | None = None


class EnrollDeviceResponse(BaseModel):
    device_id: str
    child_id: int
    device_name: str
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: str
    policy_version: int


class RefreshTokenRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=36)
    refresh_token: str = Field(min_length=8, max_length=256)


class RefreshTokenResponse(BaseModel):
    device_id: str
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: str


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    child_id: int
    name: str
    device_fingerprint: str
    policy_version: int
    last_heartbeat: datetime | None
    revoked: bool
    revoked_at: datetime | None
    created_at: datetime


class RevokedDevicesOut(BaseModel):
    revoked_device_ids: list[str]
