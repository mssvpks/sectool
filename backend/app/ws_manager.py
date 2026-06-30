"""WebSocket connection manager for real-time push notifications."""
import json
import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self):
        self._connections: dict[int, list[WebSocket]] = {}   # org_id -> [ws, ...]

    async def connect(self, ws: WebSocket, org_id: int):
        await ws.accept()
        self._connections.setdefault(org_id, []).append(ws)
        logger.debug("WS connected org=%s total=%s", org_id, len(self._connections[org_id]))

    def disconnect(self, ws: WebSocket, org_id: int):
        conns = self._connections.get(org_id, [])
        if ws in conns:
            conns.remove(ws)
        logger.debug("WS disconnected org=%s remaining=%s", org_id, len(conns))

    async def broadcast(self, org_id: int, event: str, data: Any):
        payload = json.dumps({"event": event, "data": data})
        dead: list[WebSocket] = []
        for ws in list(self._connections.get(org_id, [])):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws, org_id)

    async def broadcast_all(self, event: str, data: Any):
        for org_id in list(self._connections.keys()):
            await self.broadcast(org_id, event, data)


manager = ConnectionManager()
