"""Pydantic v2 schemas cho API OGK-Server."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from shared.constants import (
    DOMAIN_CATEGORIES,
    EVENT_TYPES,
    extract_second_level_domain,
    is_nt6_exempt_domain,
)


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


# --- Policy & Audit ([K4.2]) ---


class AppRuleItem(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    sha256: str | None = Field(default=None, max_length=64)
    reason: str = Field(default="", max_length=255)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Tên ứng dụng không được để trống.")
        return cleaned

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        cleaned = v.strip().lower()
        if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
            raise ValueError("Mã băm SHA-256 phải gồm đúng 64 ký tự hex.")
        return cleaned


class AppGroupBudget(BaseModel):
    group: str = Field(min_length=1, max_length=60)
    daily_limit_minutes: int | None = Field(default=None, ge=1, le=1440)
    apps: list[str] = Field(default_factory=list)


class AppRulesConfig(BaseModel):
    mode: Literal["blocklist", "allowlist"] = "blocklist"
    blocked_apps: list[AppRuleItem] = Field(default_factory=list)
    allowed_apps: list[AppRuleItem] = Field(default_factory=list)
    app_group_budgets: list[AppGroupBudget] = Field(default_factory=list)


class DomainRulesConfig(BaseModel):
    age_group: str = Field(default="6-11", max_length=20)
    blocked_categories: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    enforce_safesearch: bool = True
    block_doh_endpoints: bool = True

    @field_validator("blocked_categories")
    @classmethod
    def _validate_categories(cls, v: list[str]) -> list[str]:
        valid = set(DOMAIN_CATEGORIES)
        cleaned: list[str] = []
        for cat in v:
            c = cat.strip().lower()
            if c not in valid:
                raise ValueError(f"Nhóm tên miền không hợp lệ: {cat}")
            if c not in cleaned:
                cleaned.append(c)
        return cleaned

    @field_validator("blocked_domains")
    @classmethod
    def _validate_blocked_domains(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in v:
            d = raw.strip().lower().lstrip(".").rstrip(".")
            if not d:
                continue
            if "://" in d or "/" in d:
                raise ValueError("Chỉ nhập tên miền (không nhập URL đầy đủ — NT2).")
            if is_nt6_exempt_domain(d):
                raise ValueError(
                    f"Không được phép chặn tên miền miễn chặn vĩnh viễn NT6: {d}"
                )
            if d not in cleaned:
                cleaned.append(d)
        return cleaned

    @field_validator("allowed_domains")
    @classmethod
    def _validate_allowed_domains(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in v:
            d = raw.strip().lower().lstrip(".").rstrip(".")
            if not d:
                continue
            if "://" in d or "/" in d:
                raise ValueError("Chỉ nhập tên miền (không nhập URL đầy đủ — NT2).")
            if d not in cleaned:
                cleaned.append(d)
        return cleaned


class PolicyRulesSchema(BaseModel):
    weekday_quota_minutes: int = Field(default=90, ge=1, le=1440)
    weekend_quota_minutes: int = Field(default=120, ge=1, le=1440)
    weekly_schedule: list[list[int]]
    app_rules: AppRulesConfig = Field(default_factory=AppRulesConfig)
    domain_rules: DomainRulesConfig = Field(default_factory=DomainRulesConfig)
    grace_period_sec: int = Field(default=60, ge=10, le=300)
    idle_threshold_sec: int = Field(default=300, ge=30, le=1800)
    warning_thresholds_min: list[int] = Field(default_factory=lambda: [10, 5, 1])
    expire_mode: Literal["fail-open", "fail-closed"] = "fail-closed"
    expire_days: int = Field(default=3, ge=1, le=30)
    rule_author: str = Field(default="", max_length=120)

    @field_validator("weekly_schedule")
    @classmethod
    def _validate_schedule(cls, matrix: list[list[int]]) -> list[list[int]]:
        if len(matrix) != 7:
            raise ValueError("Lịch tuần phải có đúng 7 dòng (tương ứng 7 ngày).")
        for idx, row in enumerate(matrix):
            if len(row) != 48:
                raise ValueError(
                    f"Dòng ngày thứ {idx} trong lịch tuần phải có đúng 48 ô (mỗi ô 30 phút)."
                )
            for cell in row:
                if cell not in (0, 1):
                    raise ValueError("Giá trị ô trong lịch tuần chỉ được phép là 0 hoặc 1.")
        return matrix


class PolicyUpdateRequest(BaseModel):
    rules: PolicyRulesSchema
    note: str = Field(default="", max_length=255)


class PolicyOut(BaseModel):
    id: int
    child_id: int
    version: int
    rules: dict[str, Any]
    hmac_signature: str
    is_active: bool
    updated_by_user_id: int | None
    created_at: datetime
    updated_at: datetime


class PolicyHistoryResponse(BaseModel):
    items: list[PolicyOut]
    total: int
    page: int
    page_size: int


class AuditLogOut(BaseModel):
    id: int
    actor_user_id: int | None
    actor_email: str
    child_id: int | None
    action: str
    target_type: str
    target_id: str
    ip_address: str
    old_value: Any | None = None
    new_value: Any | None = None
    created_at: datetime


class AuditLogListResponse(BaseModel):
    items: list[AuditLogOut]
    total: int
    page: int
    page_size: int


# --- Heartbeat, Events & Wipe Data ([K4.3]) ---


class PendingCommandOut(BaseModel):
    id: int
    command_type: str
    payload: dict[str, Any]
    created_at: datetime


class HeartbeatRequest(BaseModel):
    status: Literal["online", "active", "idle", "locked", "offline_sync"] = "online"
    quota_used_sec: int = Field(default=0, ge=0, le=86400)
    policy_version: int = Field(default=0, ge=0)
    tray_ui_alive: bool = True
    client_time: datetime | None = None


class HeartbeatResponse(BaseModel):
    device_id: str
    server_time: datetime
    latest_policy_version: int
    policy_outdated: bool
    heartbeat_interval_sec: int
    clock_skew_sec: int | None = None
    pending_commands: list[PendingCommandOut] = Field(default_factory=list)


_FORBIDDEN_SUBJECT_TOKENS = ("://", "/", "\\", "?", "#", "&", "=", "\n", "\r")


class EventIn(BaseModel):
    idempotency_key: str = Field(min_length=4, max_length=128)
    ts: datetime
    device_id: str | None = Field(default=None, max_length=36)
    child_id: int | None = None
    type: str
    subject: str = Field(min_length=1, max_length=255)
    duration_sec: int = Field(default=0, ge=0, le=86400)
    policy_id: int | None = None

    @field_validator("idempotency_key")
    @classmethod
    def _clean_idem(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 4:
            raise ValueError("idempotency_key quá ngắn (tối thiểu 4 ký tự).")
        return cleaned

    @field_validator("type")
    @classmethod
    def _validate_event_type(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned not in EVENT_TYPES:
            raise ValueError(f"Loại sự kiện không hợp lệ: {v}")
        return cleaned

    @model_validator(mode="after")
    def _validate_and_normalize_subject(self) -> "EventIn":
        subj = self.subject.strip()
        if not subj:
            raise ValueError("subject không được để trống.")
        if any(tok in subj for tok in _FORBIDDEN_SUBJECT_TOKENS):
            raise ValueError(
                "Cấm lưu URL đầy đủ hoặc đường dẫn tệp trong trường subject (NT2)."
            )

        if self.type in ("domain_query", "blocked_domain"):
            self.subject = extract_second_level_domain(subj)
        elif self.type in ("app_start", "app_stop", "blocked_app"):
            if " - " in subj or len(subj) > 120:
                raise ValueError(
                    "Chỉ lưu tên ứng dụng, không lưu tiêu đề cửa sổ (NT2)."
                )
            self.subject = subj
        else:
            self.subject = subj
        return self


class EventBatchRequest(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class EventBatchResponse(BaseModel):
    accepted: int
    duplicates_skipped: int
    total_received: int


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    idempotency_key: str
    ts: datetime
    device_id: str
    child_id: int
    type: str
    subject: str
    duration_sec: int
    policy_id: int | None


class EventListResponse(BaseModel):
    items: list[EventOut]
    total: int
    page: int
    page_size: int


class WipeChildDataResponse(BaseModel):
    child_id: int
    deleted_events: int
    deleted_requests: int
    deleted_commands: int
    queued_wipe_commands: int
    device_ids: list[str]


# --- Commands, Requests & Reports ([K4.4]) ---


class CommandCreateRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=36)
    command_type: Literal["lock_now", "unlock", "add_15m", "wipe_local_data"]
    payload: dict[str, Any] = Field(default_factory=dict)


class CommandAckRequest(BaseModel):
    status: Literal["executed", "failed"]


class CommandOut(BaseModel):
    id: int
    device_id: str
    child_id: int
    issued_by_user_id: int | None
    command_type: str
    payload: dict[str, Any]
    status: str
    delivered_realtime: bool = False
    created_at: datetime
    delivered_at: datetime | None = None
    executed_at: datetime | None = None


class CommandListResponse(BaseModel):
    items: list[CommandOut]
    total: int
    page: int
    page_size: int


class ChildRequestCreate(BaseModel):
    request_type: Literal["extra_time", "false_positive"]
    subject: str | None = Field(default=None, max_length=255)
    requested_minutes: int | None = Field(default=None, ge=5, le=120)
    reason: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _validate_request_fields(self) -> "ChildRequestCreate":
        if self.request_type == "false_positive":
            subj = (self.subject or "").strip()
            if not subj:
                raise ValueError(
                    "Yêu cầu báo chặn nhầm bắt buộc ghi rõ tên miền hoặc ứng dụng."
                )
            if any(tok in subj for tok in _FORBIDDEN_SUBJECT_TOKENS):
                raise ValueError(
                    "Chỉ ghi tên miền hoặc tên ứng dụng, không gửi URL đầy đủ (NT2)."
                )
            if "." in subj:
                self.subject = extract_second_level_domain(subj)
            else:
                self.subject = subj
        else:
            if self.requested_minutes is None:
                self.requested_minutes = 15
            if self.subject is not None:
                self.subject = self.subject.strip() or None
        self.reason = self.reason.strip()
        return self


class ChildRequestReview(BaseModel):
    decision: Literal["approved", "rejected"]
    parent_note: str = Field(default="", max_length=500)
    grant_minutes: int | None = Field(default=None, ge=5, le=120)
    auto_allow: bool = False


class ChildRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    child_id: int
    device_id: str | None
    request_type: str
    subject: str | None
    requested_minutes: int | None
    reason: str
    status: str
    parent_note: str
    reviewed_by_user_id: int | None
    reviewed_at: datetime | None
    created_at: datetime


class ChildRequestListResponse(BaseModel):
    items: list[ChildRequestOut]
    total: int
    page: int
    page_size: int


class DailyUsageItem(BaseModel):
    date: str
    duration_sec: int
    duration_minutes: float


class WeeklyUsageItem(BaseModel):
    week_start: str
    duration_sec: int
    duration_minutes: float


class TopItem(BaseModel):
    subject: str
    duration_sec: int
    count: int


class BlockedSummary(BaseModel):
    total_blocked: int
    blocked_apps: int
    blocked_domains: int
    top_blocked_subjects: list[TopItem]


class ChildReportResponse(BaseModel):
    child_id: int
    child_name: str
    period_days: int
    generated_at: datetime
    today_usage_sec: int
    today_usage_minutes: float
    week_usage_sec: int
    week_usage_minutes: float
    daily_usage: list[DailyUsageItem]
    weekly_usage: list[WeeklyUsageItem]
    top_apps: list[TopItem]
    top_domains: list[TopItem]
    blocked_summary: BlockedSummary
    pending_requests_count: int
    recent_requests: list[ChildRequestOut]
