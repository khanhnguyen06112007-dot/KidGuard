"""Router /reports/*: tổng hợp báo cáo minh bạch dùng chung cho phụ huynh và trẻ (F3, NT5)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Child, ChildRequest, Device, Event, User
from server.schemas import (
    BlockedSummary,
    ChildReportResponse,
    ChildRequestOut,
    DailyUsageItem,
    TopItem,
    WeeklyUsageItem,
)
from server.security import (
    _ensure_utc,
    get_authorized_child,
    get_current_device,
    require_any_role,
)

router = APIRouter(prefix="/reports", tags=["reports"])


def _top_n(stats: dict[str, list[int]], limit: int = 10) -> list[TopItem]:
    ordered = sorted(
        stats.items(),
        key=lambda kv: (kv[1][0], kv[1][1], kv[0]),
        reverse=True,
    )[:limit]
    return [
        TopItem(subject=subj, duration_sec=vals[0], count=vals[1])
        for subj, vals in ordered
    ]


def build_child_report(
    db: Session,
    child: Child,
    days: int = 7,
    now: datetime | None = None,
) -> ChildReportResponse:
    """Tổng hợp báo cáo ngày/tuần, top 10 app/domain, số lần bị chặn và yêu cầu của trẻ."""
    now_utc = _ensure_utc(now) or datetime.now(timezone.utc)
    today = now_utc.date()
    start_date = today - timedelta(days=days - 1)
    start_dt = datetime(start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc)
    week_start_today = today - timedelta(days=today.weekday())

    events = (
        db.execute(
            select(Event)
            .where(Event.child_id == child.id, Event.ts >= start_dt)
            .order_by(Event.ts.asc())
        )
        .scalars()
        .all()
    )

    daily_map: dict[str, int] = {
        (start_date + timedelta(days=i)).isoformat(): 0 for i in range(days)
    }
    weekly_map: dict[str, int] = defaultdict(int)
    app_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    domain_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    blocked_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    blocked_apps = 0
    blocked_domains = 0

    for ev in events:
        ev_dt = _ensure_utc(ev.ts) or now_utc
        ev_date = ev_dt.date()
        date_key = ev_date.isoformat()
        week_key = (ev_date - timedelta(days=ev_date.weekday())).isoformat()
        dur = max(int(ev.duration_sec or 0), 0)

        if ev.type in ("app_stop", "app_start"):
            if date_key in daily_map:
                daily_map[date_key] += dur
            weekly_map[week_key] += dur
            app_stats[ev.subject][0] += dur
            app_stats[ev.subject][1] += 1
        elif ev.type == "domain_query":
            domain_stats[ev.subject][0] += dur
            domain_stats[ev.subject][1] += 1
        elif ev.type == "blocked_app":
            blocked_apps += 1
            blocked_stats[ev.subject][1] += 1
        elif ev.type == "blocked_domain":
            blocked_domains += 1
            blocked_stats[ev.subject][1] += 1

    today_usage_sec = daily_map.get(today.isoformat(), 0)
    week_usage_sec = weekly_map.get(week_start_today.isoformat(), 0)

    daily_usage = [
        DailyUsageItem(
            date=d_key,
            duration_sec=sec,
            duration_minutes=round(sec / 60.0, 2),
        )
        for d_key, sec in sorted(daily_map.items())
    ]
    weekly_usage = [
        WeeklyUsageItem(
            week_start=w_key,
            duration_sec=sec,
            duration_minutes=round(sec / 60.0, 2),
        )
        for w_key, sec in sorted(weekly_map.items())
    ]

    pending_count = int(
        db.execute(
            select(func.count(ChildRequest.id)).where(
                ChildRequest.child_id == child.id,
                ChildRequest.status == "pending",
            )
        ).scalar()
        or 0
    )
    recent_reqs = (
        db.execute(
            select(ChildRequest)
            .where(ChildRequest.child_id == child.id)
            .order_by(ChildRequest.created_at.desc(), ChildRequest.id.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )

    return ChildReportResponse(
        child_id=child.id,
        child_name=child.name,
        period_days=days,
        generated_at=now_utc,
        today_usage_sec=today_usage_sec,
        today_usage_minutes=round(today_usage_sec / 60.0, 2),
        week_usage_sec=week_usage_sec,
        week_usage_minutes=round(week_usage_sec / 60.0, 2),
        daily_usage=daily_usage,
        weekly_usage=weekly_usage,
        top_apps=_top_n(app_stats, 10),
        top_domains=_top_n(domain_stats, 10),
        blocked_summary=BlockedSummary(
            total_blocked=blocked_apps + blocked_domains,
            blocked_apps=blocked_apps,
            blocked_domains=blocked_domains,
            top_blocked_subjects=_top_n(blocked_stats, 10),
        ),
        pending_requests_count=pending_count,
        recent_requests=[ChildRequestOut.model_validate(r) for r in recent_reqs],
    )


@router.get("/children/{child_id}", response_model=ChildReportResponse)
def get_child_report(
    child_id: int,
    days: int = Query(default=7, ge=1, le=90),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> ChildReportResponse:
    """Báo cáo minh bạch mở cho cả parent và child-view (cùng bộ dữ liệu — NT5)."""
    child = get_authorized_child(db, user, child_id, write=False)
    return build_child_report(db, child, days=days)


@router.get("/device", response_model=ChildReportResponse)
def get_device_report(
    days: int = Query(default=7, ge=1, le=90),
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> ChildReportResponse:
    """Dữ liệu cho màn hình 'Hôm nay em đã dùng gì' trên Tray UI của trẻ (F3, NT5)."""
    child = db.execute(select(Child).where(Child.id == device.child_id)).scalar_one_or_none()
    if child is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy hồ sơ trẻ gắn với thiết bị.",
        )
    return build_child_report(db, child, days=days)
