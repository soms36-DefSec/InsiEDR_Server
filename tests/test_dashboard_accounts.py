"""Username + password accounts behind the dashboard's Users page."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from server.api import auth
from server.app import create_app
from server.security import accounts

ADMIN_KEY = "admin-key-0123456789"
PASSWORD = "Correct-Horse-42"
MIGRATION = Path(__file__).resolve().parents[1] / "server/storage/migrations/026_dashboard_users.sql"


class _Cursor:
    def __init__(self, cur):
        self._cur = cur

    def execute(self, sql, params=()):
        return self._cur.execute(sql.replace("%s", "?"), params)

    def __getattr__(self, name):
        return getattr(self._cur, name)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("INSIEDR_DASHBOARD_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", ADMIN_KEY)
    monkeypatch.delenv("INSIEDR_OPERATOR_ROLES", raising=False)
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(MIGRATION.read_text(encoding="utf-8"))

    @contextmanager
    def connection():
        yield SimpleNamespace(cursor=lambda: _Cursor(db.cursor()), commit=db.commit, rollback=db.rollback)

    accounts.forget()
    auth._failures.clear()
    app = create_app(storage=SimpleNamespace(pg=SimpleNamespace(connection=connection)), apply_migrations=False)
    client = TestClient(app, raise_server_exceptions=False)
    client.db = db
    yield client
    accounts.forget()
    auth._failures.clear()


def admin(client, method, path, **kwargs):
    return client.request(method, path, headers={"X-Operator-Key": ADMIN_KEY}, **kwargs)


def create(client, username="yuga", role="soc_viewer", password=PASSWORD):
    return admin(client, "POST", "/api/auth/users",
                 json={"username": username, "email": "a@example.com", "role": role, "password": password})


def sign_in(client, username, password):
    return client.post("/api/auth/session", json={"username": username, "operator_key": password})


def test_created_account_signs_in_with_its_role(client):
    assert create(client).status_code == 201
    response = sign_in(client, "Yuga", PASSWORD)
    assert response.status_code == 200
    assert response.json()["actor"] == "yuga" and response.json()["roles"] == ["soc_viewer"]
    assert client.get("/api/auth/session").json()["authenticated"] is True
    assert client.get("/api/auth/users").status_code == 403
    listed = admin(client, "GET", "/api/auth/users").json()["items"]
    assert listed[0]["last_sign_in"] and "password_hash" not in listed[0]


def test_password_is_hashed_and_wrong_passwords_fail(client):
    create(client)
    stored = client.db.execute("SELECT password_hash FROM dashboard_users").fetchone()[0]
    assert PASSWORD not in stored and stored.startswith("scrypt$")
    assert sign_in(client, "yuga", "Wrong-Horse-42").status_code == 401
    assert sign_in(client, "nobody", PASSWORD).status_code == 401
    assert sign_in(client, "yuga", ADMIN_KEY).status_code == 401


def test_admin_username_uses_the_operator_key(client):
    response = sign_in(client, "admin", ADMIN_KEY)
    assert response.status_code == 200 and response.json()["roles"] == ["admin"]


def test_deleting_an_account_ends_its_session(client):
    create(client)
    sign_in(client, "yuga", PASSWORD)
    assert admin(client, "DELETE", "/api/auth/users/yuga").status_code == 200
    assert client.get("/api/auth/session").json()["authenticated"] is False


def test_invalid_accounts_are_refused(client):
    assert create(client, password="short").status_code == 422
    assert create(client, role="root").status_code == 422
    assert create(client, username="admin").status_code == 422
    assert create(client).status_code == 201
    assert create(client).status_code == 409


def test_admin_account_cannot_delete_itself(client):
    create(client, "boss", "admin")
    sign_in(client, "boss", PASSWORD)
    assert client.delete("/api/auth/users/boss").status_code == 409
