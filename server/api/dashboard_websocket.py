"""Authenticated dashboard transport over the shared Redis Pub/Sub event bus."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
from dataclasses import dataclass, field
from datetime import date
from typing import Annotated, Literal

import anyio
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from server.api import events
from server.api.deps import OperatorPrincipal, _extract_token, get_storage, resolve_operator_token
from server.api.model_review import TriageUpdate, update_review_queue
from server.api.operator_sessions import COOKIE_NAME, resolve_session
from server.config import config

router = APIRouter(prefix="/api/v1/ws", tags=["Dashboard WebSocket"])
logger = logging.getLogger(__name__)
EVENT_TYPES = frozenset({"telemetry_changed", "agent_status", "threat_alert", "review_changed"})
EventType = Literal["telemetry_changed", "agent_status", "threat_alert", "review_changed"]
MAX_MESSAGE_BYTES = 4096
HEARTBEAT_INTERVAL = 15


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Pong(Message):
    type: Literal["pong"]
    nonce: str = Field(max_length=32)


class Command(Message):
    request_id: str = Field(min_length=1, max_length=64)


class SetFilters(Command):
    type: Literal["set_filters"]
    event_types: list[EventType] = Field(max_length=len(EVENT_TYPES))
    agent_id: str | None = Field(default=None, min_length=1, max_length=128)


class AcknowledgeReview(Command):
    type: Literal["acknowledge_review"]
    as_of: date
    agent_id: str = Field(min_length=1, max_length=128)
    note: str | None = Field(default=None, max_length=2000)


message_adapter = TypeAdapter(Annotated[Pong | SetFilters | AcknowledgeReview, Field(discriminator="type")])


def origin_allowed(socket: WebSocket) -> bool:
    origin = socket.headers.get("origin")
    if origin is None:
        return not socket.cookies.get(COOKIE_NAME)
    configured = os.environ.get("INSIEDR_DASHBOARD_WS_ORIGINS", "")
    if configured.strip():
        return origin in {entry.strip() for entry in configured.split(",")}
    scheme = "https" if socket.url.scheme == "wss" else "http"
    return origin == f"{scheme}://{socket.headers.get('host', '')}"


def authenticate(socket: WebSocket) -> OperatorPrincipal | None:
    token = _extract_token(socket, "X-Operator-Key")
    if token is None:
        try:
            session = resolve_session(socket.cookies.get(COOKIE_NAME))
        except (UnicodeError, ValueError):
            return None
        if session:
            token = session[0]
    principal = resolve_operator_token(token)
    if principal is not None:
        return principal
    if config.operator_auth_enforced:
        return None
    return OperatorPrincipal(
        actor="operator:dashboard",
        roles={"admin", "operator:containment", "operator:remediation", "operator:read", "analyst"},
    )


class SocketClosed(Exception):
    def __init__(self, code: int):
        self.code = code


@dataclass(eq=False)
class DashboardConnection:
    socket: WebSocket
    principal: OperatorPrincipal
    event_types: frozenset[str] = EVENT_TYPES
    agent_id: str | None = None
    nonce: str | None = None
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, message: dict) -> None:
        async with self.send_lock:
            await asyncio.wait_for(self.socket.send_text(json.dumps(message, default=str)), timeout=5)

    async def heartbeat(self) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_INTERVAL)
            if authenticate(self.socket) != self.principal:
                raise SocketClosed(1008)
            if self.nonce is not None:
                raise SocketClosed(1001)
            self.nonce = secrets.token_hex(12)
            await self.send({"type": "ping", "nonce": self.nonce})

    async def forward_events(self, subscriber: events.EventSubscription) -> None:
        while True:
            message = await subscriber.get()
            if subscriber.take_dropped():
                await self.send({"type": "resync", "reason": "slow_consumer"})
            event_type, data = message.get("event"), message.get("data")
            if event_type not in self.event_types or not isinstance(data, dict):
                continue
            # Existing telemetry invalidations have no host field. Keep those
            # global so filtered clients can still refresh their REST data.
            if self.agent_id and event_type != "telemetry_changed" and data.get("agent_id") != self.agent_id:
                continue
            await self.send({"type": event_type, "id": message.get("id"), "data": data})

    async def receive_commands(self) -> None:
        window_start = asyncio.get_running_loop().time()
        count = 0
        while True:
            frame = await self.socket.receive()
            if frame["type"] == "websocket.disconnect":
                raise WebSocketDisconnect(frame["code"])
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
                command = message_adapter.validate_json(raw)
            except ValidationError:
                await self.send({"type": "result", "ok": False, "error": "invalid_message"})
                continue
            if isinstance(command, Pong):
                if command.nonce == self.nonce:
                    self.nonce = None
                continue
            if authenticate(self.socket) != self.principal:
                raise SocketClosed(1008)
            if isinstance(command, SetFilters):
                self.event_types = frozenset(command.event_types)
                self.agent_id = command.agent_id
                error = None
            else:
                error = await self.acknowledge(command)
            await self.send({"type": "result", "request_id": command.request_id, "ok": error is None, "error": error})

    async def acknowledge(self, command: AcknowledgeReview) -> str | None:
        if not self.principal.has_permission("analyst"):
            return "forbidden"
        try:
            await anyio.to_thread.run_sync(
                update_review_queue, command.as_of, command.agent_id,
                TriageUpdate(analyst_status="acknowledged_suppressed", analyst_note=command.note),
                get_storage(self.socket), self.principal,
            )
        except HTTPException as exc:
            return "review_not_found" if exc.status_code == 404 else "review_unavailable"
        except Exception:
            logger.exception("Dashboard review acknowledgement failed")
            return "review_unavailable"
        events.broadcaster.publish("threats", "review_changed", {
            "agent_id": command.agent_id, "as_of": command.as_of.isoformat(),
        })
        return None


class ConnectionManager:
    """Bound connections per ASGI worker and release every subscription on exit."""

    def __init__(self, capacity: int = 64):
        self.capacity = capacity
        self.connections: set[DashboardConnection] = set()

    async def serve(self, connection: DashboardConnection) -> None:
        socket = connection.socket
        if len(self.connections) >= self.capacity:
            await socket.close(code=1013)
            return
        self.connections.add(connection)
        bus = events.broadcaster
        subscriber = bus.subscribe("dashboard", async_mode=True)
        tasks: list[asyncio.Task] = []
        close_code = 1001
        disconnected = False
        try:
            await socket.accept()
            await connection.send({"type": "ready"})
            tasks = [
                asyncio.create_task(connection.forward_events(subscriber)),
                asyncio.create_task(connection.receive_commands()),
                asyncio.create_task(connection.heartbeat()),
            ]
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        except SocketClosed as exc:
            close_code = exc.code
        except (WebSocketDisconnect, OSError):
            disconnected = True
        except StopAsyncIteration:
            pass
        except asyncio.TimeoutError:
            close_code = 1013
        except Exception:
            close_code = 1011
            logger.exception("Dashboard WebSocket failed")
        finally:
            bus.unsubscribe("dashboard", subscriber)
            self.connections.discard(connection)
            for task in tasks:
                task.cancel()
            with anyio.CancelScope(shield=True):
                await asyncio.gather(*tasks, return_exceptions=True)
                if not disconnected:
                    try:
                        await asyncio.wait_for(socket.close(code=close_code), timeout=5)
                    except (RuntimeError, OSError, WebSocketDisconnect, asyncio.TimeoutError):
                        pass


@router.websocket("/dashboard")
async def dashboard_websocket(socket: WebSocket) -> None:
    if not origin_allowed(socket):
        await socket.close(code=1008)
        return
    principal = authenticate(socket)
    if principal is None or not principal.has_permission("operator:read"):
        await socket.close(code=1008)
        return
    await socket.app.state.dashboard_connections.serve(DashboardConnection(socket, principal))
