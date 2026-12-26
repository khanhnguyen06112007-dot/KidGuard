"""[D2] Router giao diện Dashboard Phụ huynh & Chế độ xem minh bạch (Jinja2 Responsive)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import AuditLog, ChildRequest, UserSession
from server.routes.policy import get_or_create_active_policy
from server.routes.reports import build_child_report
from server.security import (
    SESSION_COOKIE_NAME,
    get_active_session,
    get_authorized_child,
    get_client_ip,
    list_authorized_children,
    list_authorized_devices,
    scope_child_owned_query,
)
from shared.constants import DOMAIN_CATEGORIES, NT6_EXEMPT_DOMAINS

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["dashboard"], include_in_schema=False)

DOMAIN_CATEGORY_LABELS: dict[str, str] = {
    "education": "Giáo dục & Học tập",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi trực tuyến",
    "age_inappropriate": "Không phù hợp lứa tuổi (mô phỏng)",
    "uncategorized": "Chưa phân loại",
}


def _optional_session(request: Request, db: Session) -> UserSession | None:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    return get_active_session(db, raw_token)


def _safe_json_load(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw


@router.get("/", response_class=HTMLResponse)
def index_page(request: Request, db: Session = Depends(get_db)):
    session = _optional_session(request, db)
    target = "/dashboard" if session is not None else "/login"
    return RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    if _optional_session(request, db) is not None:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(
        request,
        "login.html",
        {"page_title": "Đăng nhập — KidGuard", "user": None, "csrf_token": ""},
    )


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request, db: Session = Depends(get_db)):
    if _optional_session(request, db) is not None:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(
        request,
        "register.html",
        {"page_title": "Đăng ký tài khoản phụ huynh — KidGuard", "user": None, "csrf_token": ""},
    )


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_home(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    session = _optional_session(request, db)
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    user = session.user
    children = list_authorized_children(db, user)
    selected_child = None
    if children:
        if child_id is not None:
            selected_child = next((c for c in children if c.id == child_id), None)
            if selected_child is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Không có quyền truy cập hồ sơ trẻ này.",
                )
        else:
            selected_child = children[0]

    devices = (
        list_authorized_devices(db, user, child_id=selected_child.id)
        if selected_child is not None
        else []
    )
    active_policy = (
        get_or_create_active_policy(db, selected_child, ip_address=get_client_ip(request))
        if selected_child is not None
        else None
    )
    requests_list: list[ChildRequest] = []
    if selected_child is not None:
        req_stmt = scope_child_owned_query(
            select(ChildRequest),
            ChildRequest,
            user,
            child_id=selected_child.id,
            write=False,
        )
        requests_list = list(
            db.execute(
                req_stmt.order_by(ChildRequest.created_at.desc(), ChildRequest.id.desc()).limit(25)
            )
            .scalars()
            .all()
        )

    pending_requests = [r for r in requests_list if r.status == "pending"]
    active_devices = [d for d in devices if not d.revoked]

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "page_title": "Tổng quan gia đình — KidGuard",
            "active_nav": "dashboard",
            "user": user,
            "csrf_token": session.csrf_token,
            "is_parent_or_admin": user.role in ("parent", "admin"),
            "children": children,
            "selected_child": selected_child,
            "devices": devices,
            "active_devices": active_devices,
            "active_policy": active_policy,
            "policy_rules": json.loads(active_policy.rules_json) if active_policy else None,
            "pending_requests": pending_requests,
            "recent_requests": requests_list,
        },
    )


@router.get("/dashboard/children/{child_id}/policy", response_class=HTMLResponse)
def child_policy_page(
    child_id: int,
    request: Request,
    db: Session = Depends(get_db),
):
    session = _optional_session(request, db)
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    user = session.user
    child = get_authorized_child(db, user, child_id, write=False)
    children = list_authorized_children(db, user)
    active_policy = get_or_create_active_policy(db, child, ip_address=get_client_ip(request))
    rules = json.loads(active_policy.rules_json)

    return templates.TemplateResponse(
        request,
        "policy.html",
        {
            "page_title": f"Chính sách {child.name} — KidGuard",
            "active_nav": "policy",
            "user": user,
            "csrf_token": session.csrf_token,
            "is_parent_or_admin": user.role in ("parent", "admin"),
            "children": children,
            "selected_child": child,
            "policy": active_policy,
            "rules": rules,
            "rules_json": json.dumps(rules, ensure_ascii=False),
            "domain_categories": list(DOMAIN_CATEGORIES),
            "domain_category_labels": DOMAIN_CATEGORY_LABELS,
            "nt6_exempt_domains": list(NT6_EXEMPT_DOMAINS),
        },
    )


@router.get("/dashboard/children/{child_id}/reports", response_class=HTMLResponse)
def child_reports_page(
    child_id: int,
    request: Request,
    days: int = Query(default=7, ge=1, le=90),
    audit_page: int = Query(default=1, ge=1),
    db: Session = Depends(get_db),
):
    session = _optional_session(request, db)
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    user = session.user
    child = get_authorized_child(db, user, child_id, write=False)
    children = list_authorized_children(db, user)
    report = build_child_report(db, child, days=days)

    page_size = 20
    audit_base = scope_child_owned_query(
        select(AuditLog), AuditLog, user, child_id=child.id, write=False
    )
    audit_count_stmt = scope_child_owned_query(
        select(func.count(AuditLog.id)), AuditLog, user, child_id=child.id, write=False
    )
    audit_total = int(db.execute(audit_count_stmt).scalar() or 0)
    audit_rows = (
        db.execute(
            audit_base.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset((audit_page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    audit_items = [
        {
            "id": r.id,
            "actor_email": r.actor_email or "Hệ thống",
            "action": r.action,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "ip_address": r.ip_address or "—",
            "old_value_pretty": json.dumps(_safe_json_load(r.old_value_json), ensure_ascii=False, indent=2)
            if r.old_value_json
            else "",
            "new_value_pretty": json.dumps(_safe_json_load(r.new_value_json), ensure_ascii=False, indent=2)
            if r.new_value_json
            else "",
            "created_at": r.created_at,
        }
        for r in audit_rows
    ]
    total_pages = max(1, (audit_total + page_size - 1) // page_size)

    return templates.TemplateResponse(
        request,
        "reports.html",
        {
            "page_title": f"Báo cáo & Kiểm toán {child.name} — KidGuard",
            "active_nav": "reports",
            "user": user,
            "csrf_token": session.csrf_token,
            "is_parent_or_admin": user.role in ("parent", "admin"),
            "children": children,
            "selected_child": child,
            "days": days,
            "report": report,
            "report_json": report.model_dump_json(),
            "audit_items": audit_items,
            "audit_total": audit_total,
            "audit_page": audit_page,
            "audit_total_pages": total_pages,
        },
    )
