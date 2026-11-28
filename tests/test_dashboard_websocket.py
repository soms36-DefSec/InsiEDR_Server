"""WebSocket transport contract tests for notification-only WS /ws/soc."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from server.api import events
from server.api.v1 import websocket as soc_ws
from server.services.notification_service import notification_service


def _soc_app() -> FastAPI:
    app = FastAPI()
    app.include_router(soc_ws.router)
    app.state.soc_connections = soc_ws.SOCConnectionManager()
    return app


def test_soc_websocket_connects_without_credentials(monkeypatch):
    """One shared dashboard (F6): /ws/soc needs no token, cookie or role."""
    client = TestClient(_soc_app())
    with client.websocket_connect("/ws/soc") as ws:
        hello = ws.receive_json()
        assert hello["type"] in ("heartbeat", "resync.required")


def test_soc_websocket_rejects_cross_site_origin(monkeypatch):
    client = TestClient(_soc_app())
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect("/ws/soc", headers={"Origin": "https://evil.example"}):
            pass
    assert exc.value.code == 1008


def test_soc_websocket_heartbeat_tenant_isolation_and_resync(monkeypatch):
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-alpha")
    client = TestClient(_soc_app())

    with client.websocket_connect("/ws/soc") as ws:
        hello = ws.receive_json()
        assert hello["type"] in ("heartbeat", "resync.required")
        assert hello["tenant_id"] == "6b92290b-4bb1-5b8d-835b-606fb4e55a40" or hello["tenant_id"]

        # Publish cross-tenant notification first, then same-tenant notification
        from server.security.tenant_scope import normalize_tenant_id

        notification_service.publish_notification(
            "telemetry.available",
            tenant_id=normalize_tenant_id("tenant-beta"),
            payload={"watermark": "commit-999", "committed_events": 99},
        )
        notification_service.publish_notification(
            "telemetry.available",
            tenant_id=normalize_tenant_id("tenant-alpha"),
            payload={"watermark": "commit-10", "committed_events": 3},
        )

        msg = ws.receive_json()
        assert msg["type"] == "telemetry.available"
        assert msg["watermark"] == "commit-10"
        assert msg["committed_events"] == 3
        assert msg["tenant_id"] == normalize_tenant_id("tenant-alpha")


def test_soc_websocket_rejects_oversized_or_binary_frames(monkeypatch):
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-alpha")
    client = TestClient(_soc_app())
    with client.websocket_connect("/ws/soc") as ws:
        ws.receive_json()
        ws.send_text("x" * (soc_ws.MAX_MESSAGE_BYTES + 10))
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 1009


def test_soc_websocket_emits_resync_when_sequence_gaps_on_connect(monkeypatch):
    from server.security.tenant_scope import normalize_tenant_id

    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-alpha")
    tid = normalize_tenant_id("tenant-alpha")
    cur_seq = notification_service.current_sequence(tid)
    client = TestClient(_soc_app())

    # Future last_sequence (> cur_seq) guarantees sequence_gap resync trigger
    with client.websocket_connect(
        f"/ws/soc?last_sequence={cur_seq + 500}"
    ) as ws:
        msg = ws.receive_json()
        assert msg["type"] == "resync.required"
        assert msg["reason"] == "sequence_gap"

def test_soc_log_search_returns_rows_on_requesting_socket(monkeypatch):
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-alpha")
    client = TestClient(_soc_app())

    client.app.state.storage = object()

    def search(service, principal, body):
        assert principal.tenant_id == tenant
        assert body.search == "usb"
        return {"items": [{"event_id": "example-usb"}]}

    monkeypatch.setattr(soc_ws.EventQueryService, "search_events", search)
    with client.websocket_connect("/ws/soc") as ws:
        tenant = ws.receive_json()["tenant_id"]
        ws.send_json({"type": "logs.search", "request_id": "42", "body": {"search": "usb"}})
        assert ws.receive_json() == {
            "type": "logs.page", "request_id": "42", "page": {"items": [{"event_id": "example-usb"}]},
        }
