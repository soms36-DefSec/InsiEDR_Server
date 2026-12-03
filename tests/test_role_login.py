"""Dashboard login, roles, and the API checks behind them."""
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from server.api import auth
from server.api.deps import ROUTE_PERMISSIONS, dashboard_principal, required_permission
from server.api.operator_sessions import COOKIE_NAME
from server.app import create_app
from server.security.rbac import has_permission
from tests.route_helpers import all_routes

KEYS = {
    "admin": "admin-key-0123456789",
    "viewer": "viewer-key-0123456789",
    "senior": "senior-key-0123456789",
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("INSIEDR_DASHBOARD_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", KEYS["admin"])
    monkeypatch.setenv("INSIEDR_OPERATOR_ROLES",
                       f"{KEYS['viewer']}:soc_viewer;{KEYS['senior']}:senior_analyst")
    monkeypatch.setenv("INSIEDR_SECRET_KEY", "test-secret-value")
    auth._failures.clear()
    yield TestClient(create_app(storage=Mock(), apply_migrations=False), raise_server_exceptions=False)
    auth._failures.clear()


def login(client, key):
    return client.post("/api/auth/session", json={"operator_key": key})


def _dashboard_routes(app):
    def calls(dependant):
        for sub in dependant.dependencies:
            yield sub.call
            yield from calls(sub)

    return [r for r in all_routes(app)
            if getattr(r, "dependant", None) is not None and dashboard_principal in set(calls(r.dependant))]


def test_every_dashboard_route_rejects_anonymous(client):
    routes = _dashboard_routes(client.app)
    assert len(routes) > 80
    for route in routes:
        method = sorted(route.methods - {"HEAD"})[0]
        path = route.path.replace("{", "").replace("}", "")
        assert client.request(method, path, json={}).status_code == 401, (method, route.path)


def test_every_write_route_has_an_explicit_permission(client):
    routes = _dashboard_routes(client.app)
    assert len(routes) > 80  # an empty list would make this check pass without checking anything
    missing = {r.endpoint.__name__ for r in routes
               if not r.methods <= {"GET", "HEAD"} and r.endpoint.__name__ not in ROUTE_PERMISSIONS}
    assert missing == set()


def test_unlisted_write_needs_admin():
    def brand_new_route():
        pass

    assert required_permission(brand_new_route, "POST") == "admin"
    assert not has_permission({"senior_analyst"}, "admin")


def test_login_session_and_logout(client):
    assert client.get("/api/auth/session").json() == {"authenticated": False, "auth_required": True}
    response = login(client, KEYS["viewer"])
    assert response.status_code == 200
    assert response.json()["roles"] == ["soc_viewer"]
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert KEYS["viewer"] not in response.text + cookie
    assert client.get("/api/auth/session").json()["authenticated"] is True
    client.delete("/api/auth/session")
    assert client.get("/api/auth/session").json()["authenticated"] is False


@pytest.mark.parametrize("key", ["wrong-key-0123456789", "not-the-key"])
def test_wrong_keys_are_rejected(client, key):
    assert login(client, key).status_code == 401


def test_short_keys_work_in_development_only(monkeypatch):
    from server.config import config

    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", "sastra123")
    monkeypatch.setenv("INSIEDR_ENVIRONMENT", "development")
    assert "sastra123" in config.operator_roles
    monkeypatch.setenv("INSIEDR_ENVIRONMENT", "production")
    assert "sastra123" not in config.operator_roles


def test_roles_are_enforced_by_the_api(client):
    isolate = "/api/agents/PC-1/isolate"
    assert client.post(isolate, json={}, headers={"X-Operator-Key": KEYS["viewer"]}).status_code == 403
    assert client.post(isolate, json={}, headers={"X-Operator-Key": KEYS["senior"]}).status_code not in (401, 403)
    pause = "/api/operations/pause-ingestion"
    assert client.post(pause, headers={"X-Operator-Key": KEYS["senior"]}).status_code == 403
    assert client.get("/api/v1/exports", headers={"X-Operator-Key": KEYS["viewer"]}).status_code == 403


def test_viewer_cannot_search_payloads(client):
    body = {"search": "secret", "search_scope": "payload"}
    response = client.post("/api/v1/events/search", json=body, headers={"X-Operator-Key": KEYS["viewer"]})
    assert response.status_code == 403


def test_tampered_cookie_and_removed_key_lose_access(client, monkeypatch):
    login(client, KEYS["viewer"])
    good = client.cookies[COOKIE_NAME]
    client.cookies.clear()
    client.cookies.set(COOKIE_NAME, good[:-1] + ("0" if good[-1] != "0" else "1"))
    assert client.get("/api/auth/session").json()["authenticated"] is False
    client.cookies.clear()
    client.cookies.set(COOKIE_NAME, good)
    assert client.get("/api/auth/session").json()["authenticated"] is True
    monkeypatch.setenv("INSIEDR_OPERATOR_ROLES", "")
    assert client.get("/api/auth/session").json()["authenticated"] is False


def test_repeated_failures_are_throttled(client):
    for _ in range(auth.MAX_FAILURES):
        assert login(client, "wrong-key-0123456789").status_code == 401
    assert login(client, KEYS["admin"]).status_code == 429


def test_one_users_failures_do_not_lock_out_others(client):
    for _ in range(auth.MAX_FAILURES):
        body = {"username": "someone-else", "operator_key": "wrong-key-0123456789"}
        assert client.post("/api/auth/session", json=body).status_code in (401, 500)
    assert login(client, KEYS["admin"]).status_code == 200


def test_one_address_cannot_try_many_usernames_forever(client):
    for _ in range(auth.MAX_FAILURES_PER_IP):
        auth._recent_failures("testclient", add=True)
    assert login(client, KEYS["admin"]).status_code == 429


def test_websocket_needs_login(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/soc"):
            pass


def test_agent_auth_flag_does_not_open_the_dashboard(client, monkeypatch):
    monkeypatch.setenv("INSIEDR_AUTH_ENFORCED", "false")
    assert client.get("/api/agents").status_code == 401


def test_production_cannot_disable_login(monkeypatch):
    from server.config import config

    monkeypatch.setenv("INSIEDR_ENVIRONMENT", "production")
    monkeypatch.setenv("INSIEDR_DASHBOARD_AUTH_ENFORCED", "false")
    assert config.operator_auth_enforced is True
