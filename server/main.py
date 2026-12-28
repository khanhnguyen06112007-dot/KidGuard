"""Entrypoint FastAPI + Uvicorn TLS 1.2+ cho OGK-Server."""

from __future__ import annotations

import asyncio
import ssl
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from server.config import get_settings
from server.database import SessionLocal, init_db, retention_cleanup_loop, seed_domain_categories
from server.routes import audit, auth, commands, dashboard, enroll, events, heartbeat, policy, reports, requests
from server.security import get_client_ip, ip_rate_limiter


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Khởi tạo DB (WAL), nạp danh mục tên miền và chạy nền tác vụ dọn dữ liệu 90 ngày."""
    init_db()
    with SessionLocal() as db:
        seed_domain_categories(db)
    if sys.platform == "win32":
        loop = asyncio.get_running_loop()

        def _win_exc_handler(ev_loop, context):
            exc = context.get("exception")
            msg = str(context.get("message") or "")
            if (
                isinstance(exc, ConnectionResetError)
                and getattr(exc, "winerror", None) == 10054
                and "_call_connection_lost" in msg
            ):
                return
            ev_loop.default_exception_handler(context)

        loop.set_exception_handler(_win_exc_handler)
    stop_event = asyncio.Event()
    cleanup_task = asyncio.create_task(
        retention_cleanup_loop(
            session_factory=SessionLocal,
            interval_hours=24.0,
            stop_event=stop_event,
        )
    )
    try:
        yield
    finally:
        stop_event.set()
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass


def create_app() -> FastAPI:
    """Tạo và cấu hình ứng dụng FastAPI OGK-Server."""
    application = FastAPI(
        title="KidGuard (OpenGuard Kids) Server",
        version="1.0.0",
        description="API & WebSocket máy chủ cho hệ thống quản lý sử dụng máy tính của trẻ em (minh bạch hai chiều).",
        lifespan=lifespan,
    )

    @application.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        if request.url.path != "/health" and not request.url.path.startswith("/static/"):
            client_ip = get_client_ip(request)
            limit = get_settings().rate_limit_per_minute
            allowed, retry_after = ip_rate_limiter.check(
                scope="global",
                client_ip=client_ip,
                limit=limit,
                window_sec=60.0,
            )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Quá nhiều yêu cầu từ địa chỉ IP này."},
                    headers={"Retry-After": str(retry_after)},
                )
        return await call_next(request)

    @application.get("/health", tags=["system"])
    def health_check() -> dict[str, str]:
        return {"status": "ok", "service": "kidguard-server"}

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.is_dir():
        application.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    application.include_router(dashboard.router)
    application.include_router(auth.router)
    application.include_router(enroll.router)
    application.include_router(policy.router)
    application.include_router(audit.router)
    application.include_router(heartbeat.router)
    application.include_router(events.router)
    application.include_router(commands.router)
    application.include_router(requests.router)
    application.include_router(reports.router)
    return application


app = create_app()


def run_server() -> None:
    """Chạy OGK-Server bằng Uvicorn với TLS 1.2+."""
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "server.main:app",
        host=settings.server_host,
        port=settings.server_port,
        ssl_certfile=settings.tls_cert_path,
        ssl_keyfile=settings.tls_key_path,
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
    )


if __name__ == "__main__":
    run_server()
