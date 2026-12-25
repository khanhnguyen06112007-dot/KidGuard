"""Tiện ích bảo mật & mã hóa cho OGK-Server (AES-256-GCM, băm bí mật)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session, joinedload

from server.config import get_settings
from server.database import get_db
from shared.constants import USER_ROLES, canonicalize_policy_payload

if TYPE_CHECKING:
    from server.models import AuditLog, Child, ChildRequest, Device, Policy, User, UserSession

_NONCE_SIZE = 12
_TAG_SIZE = 16
_KEY_SIZE = 32
_TOKEN_PREFIX = "v1:"
MIN_PASSWORD_LENGTH = 10

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
_DUMMY_PASSWORD_HASH = _PASSWORD_HASHER.hash("KidGuardDummyTimingProtection#2026")


class SecurityConfigError(RuntimeError):
    """Ném ra khi thiếu hoặc sai định dạng khóa bảo mật trong biến môi trường."""


def generate_aes_gcm_key_b64() -> str:
    """Sinh khóa AES-256-GCM ngẫu nhiên 32 byte dạng Base64."""
    return base64.b64encode(os.urandom(_KEY_SIZE)).decode("ascii")


def get_aes_gcm_key() -> bytes:
    """Đọc khóa AES-256-GCM từ biến môi trường AES_GCM_KEY_B64 (không hardcode)."""
    raw_b64 = (get_settings().aes_gcm_key_b64 or os.environ.get("AES_GCM_KEY_B64", "")).strip()
    if not raw_b64 or raw_b64.startswith("REPLACE_WITH_"):
        raise SecurityConfigError(
            "Thiếu khóa AES_GCM_KEY_B64 hợp lệ trong biến môi trường (.env)."
        )
    try:
        key = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecurityConfigError("AES_GCM_KEY_B64 không phải chuỗi Base64 hợp lệ.") from exc

    if len(key) != _KEY_SIZE:
        raise SecurityConfigError(
            f"AES_GCM_KEY_B64 phải giải mã ra đúng {_KEY_SIZE} bytes (nhận được {len(key)})."
        )
    return key


def encrypt_field(
    plaintext: str,
    aad: bytes | None = None,
    key: bytes | None = None,
) -> str:
    """Mã hóa chuỗi bằng AES-256-GCM kèm nonce ngẫu nhiên 12 bytes."""
    active_key = key if key is not None else get_aes_gcm_key()
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = AESGCM(active_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    payload = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_TOKEN_PREFIX}{payload}"


def decrypt_field(
    token: str,
    aad: bytes | None = None,
    key: bytes | None = None,
) -> str:
    """Giải mã chuỗi AES-256-GCM định dạng 'v1:<base64url(nonce+ct+tag)>'."""
    if not isinstance(token, str) or not token.startswith(_TOKEN_PREFIX):
        raise ValueError("Token mã hóa không đúng định dạng v1.")

    active_key = key if key is not None else get_aes_gcm_key()
    encoded = token[len(_TOKEN_PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Token mã hóa không phải Base64URL hợp lệ.") from exc

    if len(raw) < _NONCE_SIZE + _TAG_SIZE:
        raise ValueError("Dữ liệu mã hóa bị cắt cụt hoặc quá ngắn.")

    nonce = raw[:_NONCE_SIZE]
    ciphertext = raw[_NONCE_SIZE:]
    try:
        plaintext_bytes = AESGCM(active_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Giải mã AES-GCM thất bại: sai khóa, sai AAD hoặc dữ liệu bị chỉnh sửa.") from exc

    return plaintext_bytes.decode("utf-8")


def encrypt_json_field(
    data: dict[str, Any],
    aad: bytes | None = None,
    key: bytes | None = None,
) -> str:
    """Tuần tự hóa dict JSON chuẩn hóa rồi mã hóa AES-256-GCM."""
    serialized = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return encrypt_field(serialized, aad=aad, key=key)


def decrypt_json_field(
    token: str,
    aad: bytes | None = None,
    key: bytes | None = None,
) -> dict[str, Any]:
    """Giải mã AES-256-GCM và parse lại thành dict JSON."""
    parsed = json.loads(decrypt_field(token, aad=aad, key=key))
    if not isinstance(parsed, dict):
        raise ValueError("Dữ liệu giải mã không phải JSON object.")
    return parsed


def hash_secret_sha256(value: str) -> str:
    """Băm SHA-256 hex cho token phiên / refresh token / bí mật thiết bị."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_secret_sha256(value: str, expected_hash: str) -> bool:
    """So sánh hằng thời gian giá trị thô với hash SHA-256 đã lưu."""
    actual = hash_secret_sha256(value)
    return hmac.compare_digest(actual, expected_hash)


# ==============================================================================
# [K3.1] Chính sách mật khẩu, Argon2id, khóa tạm 15 phút & Rate limit theo IP
# ==============================================================================


class PasswordPolicyError(ValueError):
    """Ném ra khi mật khẩu không đáp ứng chính sách tối thiểu (F5)."""


class AccountLockedError(RuntimeError):
    """Ném ra khi tài khoản đang bị khóa tạm sau 5 lần đăng nhập sai liên tiếp."""

    def __init__(self, locked_until: datetime, retry_after_sec: int) -> None:
        self.locked_until = locked_until
        self.retry_after_sec = max(retry_after_sec, 1)
        super().__init__(
            f"Tài khoản đang bị khóa tạm. Vui lòng thử lại sau {self.retry_after_sec} giây."
        )


def _ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def validate_password_strength(password: str) -> None:
    """Bắt buộc mật khẩu có độ dài tối thiểu 10 ký tự và không chỉ gồm khoảng trắng."""
    if not isinstance(password, str) or not password.strip():
        raise PasswordPolicyError("Mật khẩu không được để trống.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Mật khẩu phải có tối thiểu {MIN_PASSWORD_LENGTH} ký tự."
        )


def hash_password(password: str) -> str:
    """Kiểm tra chính sách độ dài rồi băm mật khẩu bằng Argon2id."""
    validate_password_strength(password)
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Xác minh mật khẩu với chuỗi băm Argon2id, trả về False nếu sai hoặc lỗi định dạng."""
    if not password or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """Kiểm tra chuỗi băm Argon2id có cần nâng cấp tham số hay không."""
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def is_user_locked(
    user: "User",
    now: datetime | None = None,
) -> tuple[bool, int]:
    """Kiểm tra tài khoản có đang trong thời gian khóa tạm hay không."""
    locked_until = _ensure_utc(user.locked_until)
    if locked_until is None:
        return False, 0
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    remaining = (locked_until - now_utc).total_seconds()
    if remaining <= 0:
        return False, 0
    return True, math.ceil(remaining)


def record_failed_login(
    db: "Session",
    user: "User",
    now: datetime | None = None,
) -> "User":
    """Ghi nhận 1 lần đăng nhập sai; khóa tạm 15 phút khi đạt đủ 5 lần."""
    settings = get_settings()
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= settings.login_max_attempts:
        user.locked_until = now_utc + timedelta(minutes=settings.login_lockout_minutes)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def reset_failed_logins(db: "Session", user: "User") -> "User":
    """Đặt lại bộ đếm đăng nhập sai và gỡ mốc khóa tạm sau khi đăng nhập đúng."""
    user.failed_login_attempts = 0
    user.locked_until = None
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: "Session",
    email: str,
    password: str,
    now: datetime | None = None,
) -> "User | None":
    """Xác thực tài khoản người dùng với Argon2id, chống user enumeration và khóa tạm 15 phút."""
    from server.models import User

    normalized_email = (email or "").strip().lower()
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)

    user = db.execute(
        select(User).where(User.email == normalized_email, User.is_active.is_(True))
    ).scalar_one_or_none()

    if user is None:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        return None

    locked, retry_after = is_user_locked(user, now=now_utc)
    if locked:
        locked_until = _ensure_utc(user.locked_until) or now_utc
        raise AccountLockedError(locked_until=locked_until, retry_after_sec=retry_after)

    if verify_password(password, user.password_hash):
        changed = False
        if (user.failed_login_attempts or 0) > 0 or user.locked_until is not None:
            user.failed_login_attempts = 0
            user.locked_until = None
            changed = True
        if password_needs_rehash(user.password_hash):
            user.password_hash = _PASSWORD_HASHER.hash(password)
            changed = True
        if changed:
            db.add(user)
            db.commit()
            db.refresh(user)
        return user

    # Nếu trước đó đã hết hạn khóa mà vẫn nhập sai, reset đếm mới tránh cộng dồn cũ
    if user.locked_until is not None:
        user.failed_login_attempts = 0
        user.locked_until = None

    record_failed_login(db, user, now=now_utc)
    locked_now, retry_after_now = is_user_locked(user, now=now_utc)
    if locked_now:
        locked_until = _ensure_utc(user.locked_until) or now_utc
        raise AccountLockedError(locked_until=locked_until, retry_after_sec=retry_after_now)
    return None


class IPRateLimiter:
    """Bộ giới hạn tần suất theo IP dạng sliding-window (thread-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(
        self,
        scope: str,
        client_ip: str,
        limit: int,
        window_sec: float = 60.0,
        now: float | None = None,
    ) -> tuple[bool, int]:
        """Trả về (allowed, retry_after_sec) cho cặp (scope, client_ip)."""
        ts = now if now is not None else time.monotonic()
        cutoff = ts - window_sec
        key = f"{scope}:{client_ip or 'unknown'}"

        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(math.ceil(window_sec - (ts - bucket[0])), 1)
                return False, retry_after

            bucket.append(ts)
            return True, 0

    def reset(self) -> None:
        """Xóa toàn bộ bộ đếm rate limit (dùng khi kiểm thử)."""
        with self._lock:
            self._buckets.clear()


ip_rate_limiter = IPRateLimiter()


def enforce_ip_rate_limit(
    client_ip: str,
    scope: str = "api",
    limit: int | None = None,
    window_sec: float = 60.0,
    limiter: IPRateLimiter = ip_rate_limiter,
    now: float | None = None,
) -> None:
    """Ném HTTP 429 Too Many Requests kèm header Retry-After nếu IP vượt ngưỡng."""
    effective_limit = limit if limit is not None else get_settings().rate_limit_per_minute
    allowed, retry_after = limiter.check(
        scope=scope,
        client_ip=client_ip,
        limit=effective_limit,
        window_sec=window_sec,
        now=now,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Quá nhiều yêu cầu từ địa chỉ IP này. Vui lòng thử lại sau.",
            headers={"Retry-After": str(retry_after)},
        )


# ==============================================================================
# [K3.2] Quản lý phiên làm việc phía server (12h), Cookie bảo mật & Chống CSRF
# ==============================================================================

SESSION_COOKIE_NAME = "kidguard_session"
CSRF_COOKIE_NAME = "kidguard_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_FORM_FIELD = "csrf_token"
UNSAFE_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def create_user_session(
    db: Session,
    user: "User",
    ip_address: str = "",
    user_agent: str = "",
    now: datetime | None = None,
) -> tuple[str, "UserSession"]:
    """Tạo phiên đăng nhập mới phía máy chủ (hạn 12 giờ), trả về (raw_token, UserSession)."""
    from server.models import UserSession

    settings = get_settings()
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    session_obj = UserSession(
        session_token_hash=hash_secret_sha256(raw_token),
        user_id=user.id,
        csrf_token=csrf_token,
        ip_address=(ip_address or "")[:64],
        user_agent=(user_agent or "")[:255],
        revoked=False,
        created_at=now_utc,
        expires_at=now_utc + timedelta(hours=settings.session_ttl_hours),
    )
    db.add(session_obj)
    db.commit()
    db.refresh(session_obj)
    return raw_token, session_obj


def get_active_session(
    db: Session,
    raw_session_token: str | None,
    now: datetime | None = None,
) -> "UserSession | None":
    """Truy vấn phiên hợp lệ (chưa thu hồi, chưa hết hạn 12h, tài khoản đang active)."""
    from server.models import UserSession

    if not raw_session_token:
        return None
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    token_hash = hash_secret_sha256(raw_session_token)

    session_obj = (
        db.execute(
            select(UserSession)
            .options(joinedload(UserSession.user))
            .where(
                UserSession.session_token_hash == token_hash,
                UserSession.revoked.is_(False),
            )
        )
        .unique()
        .scalar_one_or_none()
    )
    if session_obj is None:
        return None

    expires_at = _ensure_utc(session_obj.expires_at)
    if expires_at is None or expires_at <= now_utc:
        return None
    if session_obj.user is None or not session_obj.user.is_active:
        return None
    return session_obj


def revoke_session(db: Session, raw_session_token: str | None) -> bool:
    """Hủy phiên đăng nhập ngay phía máy chủ khi đăng xuất."""
    from server.models import UserSession

    if not raw_session_token:
        return False
    token_hash = hash_secret_sha256(raw_session_token)
    res = db.execute(
        update(UserSession)
        .where(
            UserSession.session_token_hash == token_hash,
            UserSession.revoked.is_(False),
        )
        .values(revoked=True)
    )
    db.commit()
    return (res.rowcount or 0) > 0


def revoke_all_user_sessions(db: Session, user_id: int) -> int:
    """Thu hồi toàn bộ phiên đang hoạt động của một người dùng."""
    from server.models import UserSession

    res = db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked.is_(False),
        )
        .values(revoked=True)
    )
    db.commit()
    return res.rowcount or 0


def set_session_cookies(
    response: Response,
    raw_session_token: str,
    csrf_token: str,
    max_age_sec: int | None = None,
) -> None:
    """Gắn cookie phiên HttpOnly, Secure, SameSite=Lax (12h) và cookie CSRF."""
    max_age = (
        max_age_sec
        if max_age_sec is not None
        else get_settings().session_ttl_hours * 3600
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session_token,
        max_age=max_age,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        path="/",
        secure=True,
        httponly=False,
        samesite="lax",
    )


def clear_session_cookies(response: Response) -> None:
    """Xóa cookie phiên và cookie CSRF khỏi trình duyệt khi đăng xuất."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=False,
        samesite="lax",
    )


def verify_csrf_token(session: "UserSession", supplied_token: str | None) -> bool:
    """So sánh hằng thời gian CSRF token client gửi lên với token lưu trong phiên."""
    if not supplied_token or not session.csrf_token:
        return False
    return hmac.compare_digest(str(supplied_token), str(session.csrf_token))


async def extract_csrf_token(request: Request) -> str | None:
    """Lấy CSRF token từ header X-CSRF-Token hoặc trường form csrf_token."""
    header_token = request.headers.get(CSRF_HEADER_NAME)
    if header_token:
        return header_token.strip()

    content_type = request.headers.get("content-type", "").lower()
    if (
        "application/x-www-form-urlencoded" in content_type
        or "multipart/form-data" in content_type
    ):
        form = await request.form()
        raw_val = form.get(CSRF_FORM_FIELD)
        if isinstance(raw_val, str) and raw_val.strip():
            return raw_val.strip()
    return None


async def enforce_csrf(request: Request, session: "UserSession") -> None:
    """Chặn mọi thao tác ghi (POST/PUT/PATCH/DELETE) nếu thiếu hoặc sai CSRF token."""
    if request.method.upper() not in UNSAFE_HTTP_METHODS:
        return
    supplied = await extract_csrf_token(request)
    if not verify_csrf_token(session, supplied):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token không hợp lệ hoặc bị thiếu.",
        )


async def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
) -> "UserSession":
    """Dependency xác thực phiên từ cookie và tự động kiểm tra CSRF cho thao tác ghi."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    session_obj = get_active_session(db, raw_token)
    if session_obj is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Phiên đăng nhập không hợp lệ hoặc đã hết hạn.",
        )
    await enforce_csrf(request, session_obj)
    return session_obj


async def get_current_user(
    session: "UserSession" = Depends(get_current_session),
) -> "User":
    """Dependency trả về người dùng đang đăng nhập sau khi đã kiểm tra phiên và CSRF."""
    return session.user


# ==============================================================================
# [K3.3] Phân quyền 3 vai trò (parent, child-view, admin) & Chống IDOR tầng SQL
# ==============================================================================


def require_roles(*allowed_roles: str) -> Callable[..., Any]:
    """Tạo FastAPI dependency kiểm tra vai trò người dùng theo danh sách cho phép."""
    if not allowed_roles:
        raise ValueError("Phải chỉ định ít nhất một vai trò hợp lệ.")
    invalid = set(allowed_roles) - set(USER_ROLES)
    if invalid:
        raise ValueError(f"Vai trò không hợp lệ: {sorted(invalid)}")
    allowed_set = frozenset(allowed_roles)

    async def _role_checker(user: "User" = Depends(get_current_user)) -> "User":
        if user.role not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Không đủ quyền thực hiện thao tác này.",
            )
        return user

    return _role_checker


require_parent_or_admin = require_roles("parent", "admin")
require_admin = require_roles("admin")
require_any_role = require_roles("parent", "child-view", "admin")


def scope_children_query(stmt: Any, user: "User", write: bool = False) -> Any:
    """Áp đặt điều kiện sở hữu bảng Child trực tiếp ở tầng truy vấn SQL (chống IDOR)."""
    from server.models import Child

    if user.role == "admin":
        return stmt
    if user.role == "parent":
        return stmt.where(Child.parent_id == user.id)
    if user.role == "child-view":
        if write:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Tài khoản child-view chỉ có quyền xem.",
            )
        return stmt.where(Child.child_user_id == user.id)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Vai trò tài khoản không hợp lệ.",
    )


def _not_found_or_forbidden(user: "User", resource_label: str) -> HTTPException:
    if user.role == "admin":
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy {resource_label}.",
        )
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Không có quyền truy cập {resource_label} này.",
    )


def get_authorized_child(
    db: Session,
    user: "User",
    child_id: int,
    write: bool = False,
) -> "Child":
    """Lấy Child sau khi kiểm tra quyền sở hữu ở tầng SQL."""
    from server.models import Child

    stmt = scope_children_query(select(Child).where(Child.id == child_id), user, write=write)
    child = db.execute(stmt).scalar_one_or_none()
    if child is None:
        raise _not_found_or_forbidden(user, "hồ sơ trẻ")
    return child


def get_authorized_device(
    db: Session,
    user: "User",
    device_id: str,
    write: bool = False,
) -> "Device":
    """Lấy Device sau khi JOIN Child và kiểm tra quyền sở hữu ở tầng SQL."""
    from server.models import Child, Device

    stmt = scope_children_query(
        select(Device)
        .join(Child, Device.child_id == Child.id)
        .where(Device.id == device_id),
        user,
        write=write,
    )
    device = db.execute(stmt).scalar_one_or_none()
    if device is None:
        raise _not_found_or_forbidden(user, "thiết bị")
    return device


def get_authorized_policy(
    db: Session,
    user: "User",
    policy_id: int,
    write: bool = False,
) -> "Policy":
    """Lấy Policy sau khi JOIN Child và kiểm tra quyền sở hữu ở tầng SQL."""
    from server.models import Child, Policy

    stmt = scope_children_query(
        select(Policy)
        .join(Child, Policy.child_id == Child.id)
        .where(Policy.id == policy_id),
        user,
        write=write,
    )
    policy = db.execute(stmt).scalar_one_or_none()
    if policy is None:
        raise _not_found_or_forbidden(user, "chính sách")
    return policy


def get_authorized_request(
    db: Session,
    user: "User",
    request_id: int,
    write: bool = False,
) -> "ChildRequest":
    """Lấy ChildRequest sau khi JOIN Child và kiểm tra quyền sở hữu ở tầng SQL."""
    from server.models import Child, ChildRequest

    stmt = scope_children_query(
        select(ChildRequest)
        .join(Child, ChildRequest.child_id == Child.id)
        .where(ChildRequest.id == request_id),
        user,
        write=write,
    )
    req_obj = db.execute(stmt).scalar_one_or_none()
    if req_obj is None:
        raise _not_found_or_forbidden(user, "yêu cầu")
    return req_obj


def list_authorized_children(db: Session, user: "User") -> list["Child"]:
    """Liệt kê hồ sơ trẻ mà người dùng được phép xem (lọc ở tầng SQL)."""
    from server.models import Child

    stmt = scope_children_query(select(Child).order_by(Child.id.asc()), user, write=False)
    return list(db.execute(stmt).scalars().all())


def list_authorized_devices(
    db: Session,
    user: "User",
    child_id: int | None = None,
) -> list["Device"]:
    """Liệt kê thiết bị mà người dùng được phép xem (lọc ở tầng SQL)."""
    from server.models import Child, Device

    if child_id is not None:
        get_authorized_child(db, user, child_id, write=False)

    stmt = select(Device).join(Child, Device.child_id == Child.id)
    if child_id is not None:
        stmt = stmt.where(Device.child_id == child_id)
    stmt = scope_children_query(stmt.order_by(Device.created_at.asc()), user, write=False)
    return list(db.execute(stmt).scalars().all())


def scope_child_owned_query(
    stmt: Any,
    model_cls: Any,
    user: "User",
    child_id: int | None = None,
    write: bool = False,
) -> Any:
    """JOIN bảng Child và lọc sở hữu ở tầng SQL cho Event/AuditLog/Command/Request/Policy."""
    from server.models import Child

    scoped = stmt.join(Child, model_cls.child_id == Child.id)
    if child_id is not None:
        scoped = scoped.where(model_cls.child_id == child_id)
    return scope_children_query(scoped, user, write=write)


# ==============================================================================
# [K4.1] Device Access Token (15 phút), Refresh Token, Enrollment & Audit helper
# ==============================================================================

_ENROLLMENT_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def get_jwt_secret() -> bytes:
    """Đọc khóa ký HS256 cho access token thiết bị từ biến môi trường JWT_SECRET_KEY."""
    raw = (get_settings().jwt_secret_key or os.environ.get("JWT_SECRET_KEY", "")).strip()
    if not raw or raw.startswith("REPLACE_WITH_"):
        raise SecurityConfigError(
            "Thiếu khóa JWT_SECRET_KEY hợp lệ trong biến môi trường (.env)."
        )
    return raw.encode("utf-8")


def issue_device_access_token(
    device: "Device",
    now: datetime | None = None,
) -> tuple[str, int]:
    """Ký access token HS256 (mặc định 15 phút) gắn với device_id và child_id."""
    ttl_sec = get_settings().access_token_ttl_minutes * 60
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    iat = int(now_utc.timestamp())
    exp = iat + ttl_sec

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": device.id,
        "child_id": device.child_id,
        "token_type": "device_access",
        "iat": iat,
        "exp": exp,
        "jti": secrets.token_hex(12),
    }

    header_b64 = _b64url_encode(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(get_jwt_secret(), signing_input, hashlib.sha256).digest()
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    return token, ttl_sec


def verify_device_access_token(
    token: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Xác minh chữ ký HS256, loại token và thời hạn exp của access token thiết bị."""
    if not isinstance(token, str):
        raise ValueError("Token thiết bị không hợp lệ.")
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Định dạng JWT không hợp lệ.")
    header_b64, payload_b64, sig_b64 = parts

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(get_jwt_secret(), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Chữ ký JWT không hợp lệ.") from exc
    if not hmac.compare_digest(actual_sig, expected_sig):
        raise ValueError("Chữ ký JWT không khớp.")

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Nội dung JWT không hợp lệ.") from exc

    if header.get("alg") != "HS256":
        raise ValueError("Thuật toán JWT không được hỗ trợ.")
    if payload.get("token_type") != "device_access" or not payload.get("sub"):
        raise ValueError("Loại token hoặc định danh thiết bị không hợp lệ.")

    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= int(now_utc.timestamp()):
        raise ValueError("Access token đã hết hạn.")
    return payload


def generate_refresh_token() -> str:
    """Sinh refresh token ngẫu nhiên an toàn cho thiết bị."""
    return f"kgr_{secrets.token_urlsafe(36)}"


def generate_enrollment_code(length: int = 8) -> str:
    """Sinh mã ghép đôi 8 ký tự in hoa dễ đọc (bỏ 0/O/1/I)."""
    return "".join(secrets.choice(_ENROLLMENT_ALPHABET) for _ in range(length))


def get_client_ip(request: Request) -> str:
    """Lấy địa chỉ IP của client (ưu tiên X-Forwarded-For nếu chạy sau reverse proxy)."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


async def get_current_device(
    request: Request,
    db: Session = Depends(get_db),
) -> "Device":
    """Dependency xác thực thiết bị qua Bearer access token và kiểm tra danh sách thu hồi."""
    from server.models import Device

    auth_header = request.headers.get("authorization", "")
    if not auth_header.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiếu Bearer access token của thiết bị.",
        )
    token = auth_header[7:].strip()
    try:
        payload = verify_device_access_token(token)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    except SecurityConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Máy chủ chưa cấu hình JWT_SECRET_KEY.",
        ) from exc

    device_id = str(payload["sub"])
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if device is None or device.revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiết bị không tồn tại hoặc đã bị thu hồi.",
        )
    return device


def write_audit_log(
    db: Session,
    action: str,
    target_type: str,
    target_id: str = "",
    actor: "User | None" = None,
    child_id: int | None = None,
    ip_address: str = "",
    old_value: Any = None,
    new_value: Any = None,
) -> "AuditLog":
    """Ghi một bản ghi nhật ký kiểm toán (ai, lúc nào, IP, giá trị cũ/mới — NT5, F4)."""
    from server.models import AuditLog

    old_json = (
        json.dumps(old_value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if old_value is not None
        else None
    )
    new_json = (
        json.dumps(new_value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if new_value is not None
        else None
    )
    entry = AuditLog(
        actor_user_id=actor.id if actor is not None else None,
        actor_email=actor.email if actor is not None else "system",
        child_id=child_id,
        action=action[:100],
        target_type=target_type[:50],
        target_id=str(target_id)[:64],
        ip_address=(ip_address or "")[:64],
        old_value_json=old_json,
        new_value_json=new_json,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


# ==============================================================================
# [K4.2] Ký và xác minh toàn vẹn HMAC-SHA256 cho chính sách (F4)
# ==============================================================================


def get_policy_hmac_secret() -> bytes:
    """Đọc khóa ký HMAC-SHA256 cho policy từ biến môi trường POLICY_HMAC_SECRET."""
    raw = (get_settings().policy_hmac_secret or os.environ.get("POLICY_HMAC_SECRET", "")).strip()
    if not raw or raw.startswith("REPLACE_WITH_"):
        raise SecurityConfigError(
            "Thiếu khóa POLICY_HMAC_SECRET hợp lệ trong biến môi trường (.env)."
        )
    return raw.encode("utf-8")


def sign_policy(
    child_id: int,
    version: int,
    rules: dict[str, Any],
    secret: bytes | None = None,
) -> str:
    """Ký toàn vẹn HMAC-SHA256 (hex chữ thường) trên nội dung policy chuẩn hóa."""
    key = secret if secret is not None else get_policy_hmac_secret()
    canonical = canonicalize_policy_payload(child_id=child_id, version=version, rules=rules)
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_policy_signature(
    child_id: int,
    version: int,
    rules: dict[str, Any],
    signature: str,
    secret: bytes | None = None,
) -> bool:
    """Xác minh hằng thời gian chữ ký HMAC-SHA256 của policy."""
    if not signature or not isinstance(signature, str):
        return False
    expected = sign_policy(child_id=child_id, version=version, rules=rules, secret=secret)
    return hmac.compare_digest(expected, signature.strip().lower())
