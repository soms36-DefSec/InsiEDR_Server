"""F6: one dashboard for everyone, with no roles and no login. F7: real client IPs in the audit log.

Agent authentication is a separate system and must keep rejecting missing or wrong agent tokens.
"""
from __future__ import annotations

import re

import pytest
from fastapi.routing import APIRoute, APIWebSocketRoute
from fastapi.testclient import TestClient
from starlette.requests import Request

from server.api import deps
from server.api.deps import DashboardPrincipal, dashboard_principal, extract_client_ip, is_trusted_proxy
from server.app import create_app
from tests.test_hardening_verification import HardenedMockStorage

DOCKER_PROXY = "172.18.0.5"   # nginx on the compose network
LAB_PC = "172.16.40.17"       # a lab agent PC: same 172.16.0.0/12 block, must NOT be trusted


def _with_peer(app, host: str):
    """Make the ASGI socket peer look like ``host`` (TestClient always uses 'testclient')."""
    async def asgi(scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = dict(scope, client=(host, 40000))
        await app(scope, receive, send)
    return asgi


@pytest.fixture
def env(monkeypatch):
    # Agent auth stays enforced; the dashboard must not care.
    monkeypatch.setenv("INSIEDR_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", "token-alpha:agent-alpha")
    monkeypatch.delenv("INSIEDR_TRUSTED_PROXIES", raising=False)
    storage = HardenedMockStorage()
    app = create_app(storage=storage, apply_migrations=False)
    return app, storage


def _dashboard_routes(app):
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        calls = []
        stack = [route.dependant]
        while stack:
            dep = stack.pop()
            calls.append(dep.call)
            stack.extend(dep.dependencies)
        if dashboard_principal in calls:
            yield route


def test_every_dashboard_route_works_without_credentials(env):
    app, _ = env
    client = TestClient(app, raise_server_exceptions=False)
    routes = list(_dashboard_routes(app))
    assert len(routes) > 50
    checked = 0
    for route in routes:
        if "GET" not in route.methods or "/stream/" in route.path:
            continue  # SSE streams never end; covered by the dependency check below
        path = re.sub(r"\{[^}]+\}", "x", route.path)
        response = client.get(path)
        assert response.status_code not in (401, 403), (path, response.status_code, response.text[:200])
        checked += 1
    assert checked > 40


def test_containment_endpoints_write_dashboard_audit_rows_with_real_ip(env):
    app, storage = env
    client = TestClient(_with_peer(app, DOCKER_PROXY))
    headers = {"X-Real-IP": "172.16.22.10", "X-Forwarded-For": "172.16.22.10"}
    actions = [
        ("isolate", {}, "isolate_host"),
        ("unisolate", {}, "unisolate_host"),
        ("terminate", {"pid": 4242}, None),
        ("lock", {}, None),
        ("rollback", {"path": r"C:\Users\alice\report.docx"}, None),
    ]
    for action, body, _ in actions:
        response = client.post(f"/api/v1/agents/agent-alpha/{action}", json=body, headers=headers)
        assert response.status_code == 200, (action, response.text)

    assert len(storage.audit_log) == len(actions)
    for row in storage.audit_log:
        assert row["actor_id"] == "dashboard"
        assert row["actor_role"] == "dashboard"
        assert row["ip_address"] == "172.16.22.10"
    assert storage.audit_log[0]["command"] == "isolate_host"


def test_spoofed_forwarded_for_from_untrusted_peer_is_ignored(env):
    app, storage = env
    client = TestClient(_with_peer(app, LAB_PC))
    response = client.post(
        "/api/v1/agents/agent-alpha/isolate",
        headers={"X-Forwarded-For": "10.9.9.9", "X-Real-IP": "10.9.9.9"},
    )
    assert response.status_code == 200
    assert storage.audit_log[-1]["ip_address"] == LAB_PC


def test_forwarded_for_from_trusted_proxy_is_honoured(env):
    app, storage = env
    client = TestClient(_with_peer(app, DOCKER_PROXY))
    response = client.post("/api/v1/agents/agent-alpha/isolate", headers={"X-Forwarded-For": "172.16.22.31"})
    assert response.status_code == 200
    assert storage.audit_log[-1]["ip_address"] == "172.16.22.31"


def _request(peer: str, headers: dict[str, str]) -> Request:
    return Request({
        "type": "http", "method": "GET", "path": "/", "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": (peer, 1234),
    })


def test_trusted_proxy_defaults_exclude_the_lab_lan(monkeypatch):
    monkeypatch.delenv("INSIEDR_TRUSTED_PROXIES", raising=False)
    assert is_trusted_proxy("172.17.0.1")
    assert is_trusted_proxy("172.18.0.5")
    assert is_trusted_proxy("172.23.255.1")      # inside 172.20.0.0/14
    assert not is_trusted_proxy("172.16.22.198")  # the VM / lab LAN
    assert not is_trusted_proxy("172.24.0.1")
    assert not is_trusted_proxy("192.168.1.1")
    assert not is_trusted_proxy("not-an-ip")


def test_extract_client_ip_rules(monkeypatch):
    monkeypatch.setenv("INSIEDR_TRUSTED_PROXIES", "10.0.0.0/8")
    # Untrusted peer: headers ignored.
    assert extract_client_ip(_request("172.18.0.5", {"X-Forwarded-For": "1.2.3.4"})) == "172.18.0.5"
    # Trusted peer: X-Real-IP wins, then the right-most X-Forwarded-For entry.
    assert extract_client_ip(_request("10.1.1.1", {"X-Real-IP": "5.6.7.8", "X-Forwarded-For": "1.2.3.4"})) == "5.6.7.8"
    assert extract_client_ip(_request("10.1.1.1", {"X-Forwarded-For": "9.9.9.9, 1.2.3.4"})) == "1.2.3.4"
    # Garbage headers from a trusted peer fall back to the peer.
    assert extract_client_ip(_request("10.1.1.1", {"X-Forwarded-For": "<script>"})) == "10.1.1.1"


def test_dashboard_principal_is_single_and_never_denies(monkeypatch):
    principal = dashboard_principal(_request("172.16.22.10", {}))
    assert isinstance(principal, DashboardPrincipal)
    assert principal.actor == "dashboard"
    assert principal.client_ip == "172.16.22.10"
    assert principal.analyst_id  # stable, deterministic id
    assert principal.analyst_id == dashboard_principal(_request("172.16.22.99", {})).analyst_id
    assert not hasattr(deps, "require_operator")


def test_soc_websocket_needs_no_credentials(env):
    app, _ = env
    client = TestClient(app)
    with client.websocket_connect("/ws/soc") as ws:
        assert ws.receive_json()["type"] in ("heartbeat", "resync.required")
    assert any(isinstance(r, APIWebSocketRoute) and r.path == "/ws/soc" for r in app.routes)


def test_operator_session_api_is_gone(env):
    app, _ = env
    client = TestClient(app)
    assert client.get("/api/auth/session").status_code == 404
    assert client.post("/api/auth/session", json={"operator_key": "x"}).status_code in (404, 405)


def test_cross_site_state_change_is_rejected_but_same_origin_and_agents_pass(env):
    app, storage = env
    client = TestClient(app)
    evil = client.post("/api/v1/agents/agent-alpha/isolate", headers={"Origin": "https://evil.example"})
    assert evil.status_code == 403
    fetch_meta = client.post("/api/v1/agents/agent-alpha/isolate", headers={"Sec-Fetch-Site": "cross-site"})
    assert fetch_meta.status_code == 403
    assert storage.audit_log == []
    same = client.post("/api/v1/agents/agent-alpha/isolate", headers={"Origin": "http://testserver"})
    assert same.status_code == 200
    same_meta = client.post("/api/v1/agents/agent-alpha/isolate", headers={"Sec-Fetch-Site": "same-origin",
                                                                          "Origin": "http://localhost:5173"})
    assert same_meta.status_code == 200
    # Cross-site reads are unaffected (CORS still governs them).
    assert client.get("/api/v1/agents", headers={"Origin": "https://evil.example"}).status_code == 200


# --- Agent authentication must be unchanged -------------------------------------------------------

@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong-token"}, {"X-Agent-Token": "wrong-token"}])
def test_agent_heartbeat_still_requires_agent_token(env, headers):
    app, _ = env
    client = TestClient(app)
    response = client.post("/api/agent/heartbeat", json={"agent_id": "agent-alpha", "hostname": "HOST-ALPHA"},
                           headers=headers)
    assert response.status_code == 401


def test_agent_heartbeat_accepts_a_valid_agent_token(env):
    app, _ = env
    client = TestClient(app)
    response = client.post("/api/agent/heartbeat", json={"agent_id": "agent-alpha", "hostname": "HOST-ALPHA"},
                           headers={"X-Agent-Token": "token-alpha", "X-Agent-ID": "agent-alpha"})
    assert response.status_code == 200


@pytest.mark.parametrize("path", ["/api/logs", "/api/v1/logs"])
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong-token"}])
def test_agent_logs_still_require_agent_token(env, path, headers):
    app, _ = env
    client = TestClient(app)
    protocol_headers = {
        "Content-Type": "application/json",
        "X-CRYPTO-SCHEME": "aes-256-gcm",
        "X-PROTOCOL-VERSION": "2.0",
        "X-AGENT-ID": "agent-alpha",
        "X-PAYLOAD-ID": "p-f6-1",
    }
    response = client.post(path, json={}, headers={**protocol_headers, **headers})
    assert response.status_code == 401


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong-token"}])
def test_batch_ingest_still_requires_agent_token(env, headers):
    app, _ = env
    client = TestClient(app)
    response = client.post("/api/v1/ingest/batch", content=b"{}",
                           headers={"Content-Type": "application/json", **headers})
    assert response.status_code == 401


def test_batch_status_and_register_drop_the_operator_token_branch(env, monkeypatch):
    app, _ = env
    client = TestClient(app)
    # An old operator key is no longer a credential on agent routes.
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", "old-op-key")
    assert client.get("/api/v1/ingest/status/b1", headers={"X-Operator-Key": "old-op-key"}).status_code == 401
    register = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "agent-new", "hostname": "NEW-PC", "agent_epoch": "e1"},
        headers={"X-Operator-Key": "old-op-key"},
    )
    assert register.status_code in (401, 422)
