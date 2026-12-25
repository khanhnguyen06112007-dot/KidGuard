"""Router /auth/*: đăng ký, đăng nhập, đăng xuất, quản lý trẻ và tài khoản child-view."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Child, User, UserSession
from server.schemas import (
    AuthResponse,
    ChildAccountCreateRequest,
    ChildCreateRequest,
    ChildOut,
    LoginRequest,
    RegisterRequest,
    UserOut,
)
from server.security import (
    SESSION_COOKIE_NAME,
    AccountLockedError,
    PasswordPolicyError,
    SecurityConfigError,
    authenticate_user,
    clear_session_cookies,
    create_user_session,
    encrypt_field,
    enforce_ip_rate_limit,
    get_authorized_child,
    get_client_ip,
    get_current_session,
    hash_password,
    list_authorized_children,
    require_any_role,
    require_parent_or_admin,
    revoke_session,
    set_session_cookies,
    write_audit_log,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _normalize_email(raw_email: str) -> str:
    email = raw_email.strip().lower()
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Địa chỉ email không hợp lệ.",
        )
    return email


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register_parent(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Đăng ký tài khoản phụ huynh (mật khẩu >= 10 ký tự, Argon2id) và mở phiên 12h."""
    client_ip = get_client_ip(request)
    enforce_ip_rate_limit(client_ip, scope="auth_register", limit=10, window_sec=60.0)

    email = _normalize_email(payload.email)
    existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email này đã được đăng ký.",
        )

    try:
        password_hash = hash_password(payload.password)
    except PasswordPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=password_hash,
        role="parent",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    raw_token, session_obj = create_user_session(
        db,
        user,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent", ""),
    )
    set_session_cookies(response, raw_token, session_obj.csrf_token)

    write_audit_log(
        db,
        action="auth.register",
        target_type="user",
        target_id=str(user.id),
        actor=user,
        ip_address=client_ip,
        new_value={"email": user.email, "role": user.role},
    )
    return AuthResponse(
        user=UserOut.model_validate(user),
        csrf_token=session_obj.csrf_token,
        expires_at=session_obj.expires_at,
    )


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Đăng nhập (khóa tạm 15 phút sau 5 lần sai, cấp cookie HttpOnly/Secure/SameSite=Lax)."""
    client_ip = get_client_ip(request)
    enforce_ip_rate_limit(client_ip, scope="auth_login", limit=20, window_sec=60.0)

    try:
        user = authenticate_user(db, payload.email, payload.password)
    except AccountLockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_sec)},
        ) from exc

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không chính xác.",
        )

    raw_token, session_obj = create_user_session(
        db,
        user,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent", ""),
    )
    set_session_cookies(response, raw_token, session_obj.csrf_token)
    return AuthResponse(
        user=UserOut.model_validate(user),
        csrf_token=session_obj.csrf_token,
        expires_at=session_obj.expires_at,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    _session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    """Đăng xuất: hủy phiên ngay phía máy chủ và xóa cookie."""
    revoke_session(db, request.cookies.get(SESSION_COOKIE_NAME))
    clear_session_cookies(response)
    return {"logged_out": True}


@router.get("/me", response_model=AuthResponse)
def get_me(session: UserSession = Depends(get_current_session)) -> AuthResponse:
    """Trả thông tin tài khoản và CSRF token của phiên hiện tại."""
    return AuthResponse(
        user=UserOut.model_validate(session.user),
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
    )


@router.post("/children", response_model=ChildOut, status_code=status.HTTP_201_CREATED)
def create_child(
    payload: ChildCreateRequest,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> ChildOut:
    """Tạo hồ sơ trẻ thuộc phụ huynh đang đăng nhập."""
    notes_enc: str | None = None
    if payload.notes:
        try:
            notes_enc = encrypt_field(payload.notes.strip(), aad=f"child:{user.id}".encode("utf-8"))
        except SecurityConfigError:
            # Nếu môi trường lab chưa set AES_GCM_KEY_B64 thì từ chối lưu ghi chú nhạy cảm dạng thô
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Chưa cấu hình AES_GCM_KEY_B64 để mã hóa ghi chú nhạy cảm.",
            )

    child = Child(
        parent_id=user.id,
        name=payload.name.strip(),
        age_group=payload.age_group.strip(),
        notes_enc=notes_enc,
    )
    db.add(child)
    db.commit()
    db.refresh(child)

    write_audit_log(
        db,
        action="child.create",
        target_type="child",
        target_id=str(child.id),
        actor=user,
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={"name": child.name, "age_group": child.age_group},
    )
    return ChildOut.model_validate(child)


@router.get("/children", response_model=list[ChildOut])
def list_children(
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> list[ChildOut]:
    """Liệt kê hồ sơ trẻ được phép xem (lọc sở hữu ở tầng SQL)."""
    return [ChildOut.model_validate(c) for c in list_authorized_children(db, user)]


@router.post(
    "/children/{child_id}/child-account",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
)
def create_child_view_account(
    child_id: int,
    payload: ChildAccountCreateRequest,
    request: Request,
    user: User = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
) -> UserOut:
    """Tạo tài khoản chỉ xem (child-view) gắn với hồ sơ trẻ để trẻ xem báo cáo/audit (NT5)."""
    child = get_authorized_child(db, user, child_id, write=True)
    if child.child_user_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Hồ sơ trẻ này đã có tài khoản child-view.",
        )

    email = _normalize_email(payload.email)
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email này đã được sử dụng.",
        )

    try:
        password_hash = hash_password(payload.password)
    except PasswordPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    child_user = User(
        email=email,
        full_name=payload.full_name.strip() or child.name,
        password_hash=password_hash,
        role="child-view",
        is_active=True,
    )
    db.add(child_user)
    db.flush()

    child.child_user_id = child_user.id
    db.add(child)
    db.commit()
    db.refresh(child_user)

    write_audit_log(
        db,
        action="child.child_account_created",
        target_type="user",
        target_id=str(child_user.id),
        actor=user,
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={"email": child_user.email, "role": child_user.role},
    )
    return UserOut.model_validate(child_user)
