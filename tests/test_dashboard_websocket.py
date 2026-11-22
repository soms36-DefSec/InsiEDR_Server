import asyncio
import json
import socket as tcp
from unittest.mock import Mock

import pytest
import uvicorn
import websockets
from fastapi import FastAPI, WebSocketDisconnect
from fastapi.testclient import TestClient

from server.api import auth, dashboard_websocket as dashboard, events


PATH = "/api/v1/ws/dashboard"
ORIGIN = "http://testserver"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("INSIEDR_ENVIRONMENT", "test")
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", "test-admin")
    monkeypatch.setenv("INSIEDR_OPERATOR_ROLES", "test-reader:operator:read")
    monkeypatch.delenv("INSIEDR_DASHBOARD_WS_ORIGINS", raising=False)
    monkeypatch.setattr(events, "broadcaster", events.EventBroadcaster())
    app = FastAPI()
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.state.dashboard_connections = dashboard.ConnectionManager()
    return TestClient(app)


@pytest.mark.parametrize("token", [None, "invalid"])
def test_handshake_rejects_missing_and_unknown_credentials(client, token):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with pytest.raises(WebSocketDisconnect) as denied:
        with client.websocket_connect(PATH, headers=headers):
            pass
    assert denied.value.code == 1008


def test_session_origin_and_bounded_pool(client):
    assert client.post("/api/auth/session", json={"operator_key": "test-admin"}).status_code == 200
    client.app.state.dashboard_connections.capacity = 1
    with pytest.raises(WebSocketDisconnect) as denied:
        with client.websocket_connect(PATH, headers={"Origin": "https://other.example"}):
            pass
    assert denied.value.code == 1008
    with client.websocket_connect(PATH, headers={"Origin": ORIGIN}) as socket:
        assert socket.receive_json() == {"type": "ready"}
        with pytest.raises(WebSocketDisconnect) as at_capacity:
            with client.websocket_connect(PATH, headers={"Origin": ORIGIN}):
                pass
        assert at_capacity.value.code == 1013
    assert not events.broadcaster._subscribers["dashboard"]
    assert not client.app.state.dashboard_connections.connections


def test_event_filters_and_analyst_permission(client, monkeypatch):
    update = Mock()
    monkeypatch.setattr(dashboard, "update_review_queue", update)
    with client.websocket_connect(PATH, headers={"Authorization": "Bearer test-reader"}) as socket:
        assert socket.receive_json()["type"] == "ready"
        socket.send_json({"type": "set_filters", "request_id": "1", "event_types": ["agent_status"], "agent_id": "selected"})
        assert socket.receive_json()["ok"]
        events.dispatch_telemetry_event("skipped", invalidate=False)
        events.dispatch_agent_event({"agent_id": "other"})
        events.dispatch_agent_event({"agent_id": "selected"})
        message = socket.receive_json()
        assert message["type"] == "agent_status"
        assert message["id"] and message["data"]["agent_id"] == "selected"
        socket.send_json({"type": "acknowledge_review", "request_id": "2", "as_of": "2026-11-22", "agent_id": "selected"})
        assert socket.receive_json()["error"] == "forbidden"
        update.assert_not_called()


def test_acknowledge_uses_existing_triage_operation(client, monkeypatch):
    update = Mock()
    monkeypatch.setattr(dashboard, "update_review_queue", update)
    with client.websocket_connect(PATH, headers={"Authorization": "Bearer test-admin"}) as socket:
        assert socket.receive_json()["type"] == "ready"
        socket.send_json({"type": "acknowledge_review", "request_id": "1", "as_of": "2026-11-22", "agent_id": "selected"})
        messages = [socket.receive_json(), socket.receive_json()]
        assert {message["type"] for message in messages} == {"result", "review_changed"}
        assert next(message for message in messages if message["type"] == "result")["ok"]
        assert update.call_args.args[2].analyst_status == "acknowledged_suppressed"
        assert update.call_args.args[4].has_permission("analyst")


def test_heartbeat_closes_socket_without_pong(client, monkeypatch):
    monkeypatch.setattr(dashboard, "HEARTBEAT_INTERVAL", 0.05)
    with client.websocket_connect(PATH, headers={"Authorization": "Bearer test-admin"}) as socket:
        assert socket.receive_json()["type"] == "ready"
        ping = socket.receive_json()
        socket.send_json({"type": "pong", "nonce": ping["nonce"]})
        assert socket.receive_json()["type"] == "ping"
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
        assert closed.value.code == 1001


@pytest.mark.asyncio
async def test_uvicorn_dashboard_upgrade_and_delivery(client):
    listener = tcp.socket()
    listener.bind(("127.0.0.1", 0))
    host, port = listener.getsockname()
    server = uvicorn.Server(uvicorn.Config(client.app, log_level="error", lifespan="off"))
    running = asyncio.create_task(server.serve(sockets=[listener]))
    try:
        async with asyncio.timeout(5):
            while not server.started:
                await asyncio.sleep(0.01)
            url = f"ws://{host}:{port}{PATH}"
            with pytest.raises(websockets.exceptions.InvalidStatus) as rejected:
                async with websockets.connect(url):
                    pytest.fail("Anonymous upgrade succeeded")
            assert rejected.value.response.status_code == 403
            async with websockets.connect(url, additional_headers={"Authorization": "Bearer test-reader"}) as ws:
                assert ws.response.status_code == 101
                assert json.loads(await ws.recv()) == {"type": "ready"}
                events.dispatch_threat_event({"username": "test", "risk_score": 90})
                assert json.loads(await ws.recv())["type"] == "threat_alert"
    finally:
        server.should_exit = True
        await asyncio.wait_for(running, timeout=5)
        listener.close()
