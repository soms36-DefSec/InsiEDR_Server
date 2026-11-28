"""Authenticated SOC notifications and log queries at WS /ws/soc."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from server.api import events
from server.api.deps import OperatorPrincipal, get_storage, _extract_token, resolve_operator_token
from server.api.operator_sessions import COOKIE_NAME, resolve_session
from server.config import config
from server.security.tenant_scope import deterministic_analyst_id
from server.services.event_query_service import EventQueryService
from server.services.filter_compiler import EventSearchRequest
from server.services.notification_service import notification_service
from server.storage.watermark import read_tenant_watermark

router = APIRouter(tags=["SOC WebSocket"])
logger = logging.getLogger("insiedr.api.v1.websocket")

HEARTBEAT_INTERVAL = 15
MAX_MESSAGE_BYTES = 4096
SOC_MESSAGE_TYPES = frozenset({
    "telemetry.available",
    "alert.created",
    "alert.updated",
    "endpoint.status",
    "risk.updated",
    "system.health",
    "export.completed",
    "resync.required",
    "heartbeat",
})


class ClientFrame(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HeartbeatAck(ClientFrame):
    type: str = Field(pattern="^(pong|heartbeat_ack)$")
    nonce: str = Field(max_length=64)


class SubscribeAck(ClientFrame):
    type: str = Field(pattern="^subscribe$")
    last_sequence: int | None = Field(default=None, ge=0)


class LogSearch(ClientFrame):
    type: str = Field(pattern="^logs.search$")
    request_id: str = Field(min_length=1, max_length=64)
    body: EventSearchRequest


client_frame_adapter = TypeAdapter(HeartbeatAck | SubscribeAck | LogSearch)


def origin_allowed(socket: WebSocket) -> bool:
    origin = socket.headers.get("origin")
    if origin is None:
        return not socket.cookies.get(COOKIE_NAME)
    configured = os.environ.get("INSIEDR_DASHBOARD_WS_ORIGINS", "")
    if configured.strip():
        return origin in {entry.strip() for entry in configured.split(",") if entry.strip()}
    scheme = "https" if socket.url.scheme == "wss" else "http"
    return origin == f"{scheme}://{socket.headers.get('host', '')}"


def authenticate_soc_socket(socket: WebSocket) -> OperatorPrincipal | None:
    token = _extract_token(socket, "X-Operator-Key")
    if token is None:
        try:
            session = resolve_session(socket.cookies.get(COOKIE_NAME))
        except (UnicodeError, ValueError):
            return None
        if session:
            token = session[0]
    principal = resolve_operator_token(token)
    if principal:
        return principal
    if not config.operator_auth_enforced:
        return OperatorPrincipal(
            actor="operator:dashboard",
            roles={"admin"},
            tenant_id=config.default_tenant_id,
            analyst_id=deterministic_analyst_id("operator:dashboard"),
        )
    return None


class SocketClosed(Exception):
    def __init__(self, code: int) -> None:
        self.code = code


@dataclass(eq=False)
class SOCConnection:
    socket: WebSocket
    principal: OperatorPrincipal
    nonce: str | None = None
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, message: dict) -> None:
        async with self.send_lock:
            await asyncio.wait_for(self.socket.send_text(json.dumps(message, default=str)), timeout=5)

    async def heartbeat(self) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_INTERVAL)
            if authenticate_soc_socket(self.socket) != self.principal:
                raise SocketClosed(1008)
            if self.nonce is not None:
                raise SocketClosed(1001)
            self.nonce = secrets.token_hex(12)
            await self.send({
                "version": 1,
                "type": "heartbeat",
                "sequence": notification_service.current_sequence(self.principal.tenant_id),
                "nonce": self.nonce,
                "scope": "tenant",
                "tenant_id": self.principal.tenant_id,
                "server_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            })

    async def forward_notifications(self, subscriber: events.EventSubscription) -> None:
        while True:
            message = await subscriber.get()
            if subscriber.take_dropped():
                await self.send({
                    "version": 1,
                    "type": "resync.required",
                    "reason": "slow_consumer",
                    "sequence": notification_service.current_sequence(self.principal.tenant_id),
                    "scope": "tenant",
                    "tenant_id": self.principal.tenant_id,
                    "server_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                })
            envelope = message.get("data")
            if not isinstance(envelope, dict):
                continue
            # Strict tenant isolation: never leak notifications across tenants.
            if envelope.get("tenant_id") and envelope.get("tenant_id") != self.principal.tenant_id:
                continue
            if envelope.get("type") not in SOC_MESSAGE_TYPES:
                continue
            await self.send(envelope)

    searches: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=1))

    async def serve_searches(self) -> None:
        while True:
            query = await self.searches.get()
            if authenticate_soc_socket(self.socket) != self.principal:
                raise SocketClosed(1008)
            try:
                service = EventQueryService(get_storage(self.socket))
                page = await asyncio.to_thread(service.search_events, self.principal, query.body)
            except Exception as exc:
                await self.send({"type": "logs.error", "request_id": query.request_id,
                                 "status": getattr(exc, "status_code", 500)})
                continue
            if authenticate_soc_socket(self.socket) != self.principal:
                raise SocketClosed(1008)
            await self.send({"type": "logs.page", "request_id": query.request_id, "page": page})

    async def receive_frames(self) -> None:
        window_start = asyncio.get_running_loop().time()
        count = 0
        while True:
            frame = await self.socket.receive()
            if frame["type"] == "websocket.disconnect":
                raise WebSocketDisconnect(frame.get("code", 1000))
            raw = frame.get("text")
            if raw is None:
                raise SocketClosed(1003)
            if len(raw.encode("utf-8")) > MAX_MESSAGE_BYTES:
                raise SocketClosed(1009)
            now = asyncio.get_running_loop().time()
            if now - window_start >= 10:
                window_start, count = now, 0
            count += 1
            if count > 30:
                raise SocketClosed(1008)
            try:
                parsed = client_frame_adapter.validate_json(raw)
            except ValidationError:
                continue
            if isinstance(parsed, LogSearch):
                if authenticate_soc_socket(self.socket) != self.principal or not self.principal.has_permission("events:read"):
                    raise SocketClosed(1008)
                try:
                    self.searches.put_nowait(parsed)
                except asyncio.QueueFull:
                    await self.send({"type": "logs.error", "request_id": parsed.request_id, "status": 429})
            elif isinstance(parsed, HeartbeatAck):
                if parsed.nonce == self.nonce:
                    self.nonce = None
            elif isinstance(parsed, SubscribeAck) and parsed.last_sequence is not None:
                current = notification_service.current_sequence(self.principal.tenant_id)
                oldest = notification_service.oldest_retained_sequence(self.principal.tenant_id)
                if parsed.last_sequence > current or (oldest > 0 and parsed.last_sequence < oldest):
                    await self.send({
                        "version": 1,
                        "type": "resync.required",
                        "reason": "sequence_gap",
                        "sequence": current,
                        "scope": "tenant",
                        "tenant_id": self.principal.tenant_id,
                        "server_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                    })


class SOCConnectionManager:
    def __init__(self, capacity: int = 128) -> None:
        self.capacity = capacity
        self.connections: set[SOCConnection] = set()

    async def serve(self, connection: SOCConnection, *, last_sequence: int | None = None) -> None:
        socket = connection.socket
        if len(self.connections) >= self.capacity:
            await socket.close(code=1013)
            return
        self.connections.add(connection)
        subscriber = events.broadcaster.subscribe("soc", async_mode=True)
        tasks: list[asyncio.Task] = []
        close_code = 1001
        disconnected = False
        try:
            await socket.accept()
            storage = getattr(socket.app.state, "storage", None)
            wm = read_tenant_watermark(storage, connection.principal.tenant_id)
            cur_seq = notification_service.current_sequence(connection.principal.tenant_id)
            oldest = notification_service.oldest_retained_sequence(connection.principal.tenant_id)
            if last_sequence is not None and (last_sequence > cur_seq or (oldest > 0 and last_sequence < oldest)):
                await connection.send({
                    "version": 1,
                    "type": "resync.required",
                    "reason": "sequence_gap",
                    "sequence": cur_seq,
                    "watermark": wm["watermark"],
                    "scope": "tenant",
                    "tenant_id": connection.principal.tenant_id,
                    "server_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                })
            else:
                await connection.send({
                    "version": 1,
                    "type": "heartbeat",
                    "sequence": cur_seq,
                    "watermark": wm["watermark"],
                    "scope": "tenant",
                    "tenant_id": connection.principal.tenant_id,
                    "server_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                })

            tasks = [
                asyncio.create_task(connection.heartbeat()),
                asyncio.create_task(connection.forward_notifications(subscriber)),
                asyncio.create_task(connection.receive_frames()),
                asyncio.create_task(connection.serve_searches()),
            ]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if isinstance(exc, WebSocketDisconnect):
                    disconnected = True
                elif isinstance(exc, SocketClosed):
                    close_code = exc.code
                elif exc is not None:
                    logger.warning("SOC WebSocket task failed: %s", exc)
        except WebSocketDisconnect:
            disconnected = True
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            events.broadcaster.unsubscribe("soc", subscriber)
            self.connections.discard(connection)
            if not disconnected:
                try:
                    await socket.close(code=close_code)
                except Exception:
                    pass


@router.websocket("/ws/soc")
async def soc_websocket(
    socket: WebSocket,
    last_sequence: int | None = Query(default=None, ge=0),
) -> None:
    principal = authenticate_soc_socket(socket)
    if principal is None or not principal.has_permission("events:read") or not origin_allowed(socket):
        await socket.close(code=1008)
        return
    manager = getattr(socket.app.state, "soc_connections", None)
    if manager is None:
        manager = socket.app.state.soc_connections = SOCConnectionManager()
    await manager.serve(SOCConnection(socket, principal), last_sequence=last_sequence)
