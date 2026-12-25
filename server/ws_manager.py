"""Quản lý kết nối WebSocket thời gian thực cho OGK-Agent (đẩy lệnh khẩn < 5s)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class AgentWebSocketManager:
    """Quản lý map device_id -> WebSocket để đẩy lệnh khẩn với độ trễ dưới 5 giây."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._connections: dict[str, WebSocket] = {}

    async def connect(self, device_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        old_ws: WebSocket | None = None
        async with self._lock:
            old_ws = self._connections.get(device_id)
            self._connections[device_id] = websocket
        if old_ws is not None and old_ws is not websocket:
            try:
                await old_ws.close(code=1000, reason="Replaced by newer connection")
            except Exception:
                pass

    async def disconnect(self, device_id: str, websocket: WebSocket | None = None) -> None:
        async with self._lock:
            current = self._connections.get(device_id)
            if current is None:
                return
            if websocket is None or current is websocket:
                self._connections.pop(device_id, None)

    def is_online(self, device_id: str) -> bool:
        return device_id in self._connections

    async def send_command(self, device_id: str, payload: dict[str, Any]) -> bool:
        """Gửi JSON lệnh khẩn tới thiết bị đang online; trả False nếu offline hoặc lỗi gửi."""
        async with self._lock:
            ws = self._connections.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(payload)
            return True
        except Exception:
            logger.warning("Gửi lệnh WebSocket tới thiết bị %s thất bại; sẽ giữ ở hàng đợi.", device_id)
            await self.disconnect(device_id, ws)
            return False


ws_manager = AgentWebSocketManager()
