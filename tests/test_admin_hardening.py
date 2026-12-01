from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app import api as api_module
from app.db import Base, get_db
from app.main import app
from app.migrations import upgrade
from app.models import AuditLog, User
from app.security import audit, hash_password, make_token, safe_audit_detail


@pytest.fixture
def admin_platform(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/admin.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    users = [
        User(username="admin-a", role="administrator", pw_hash=hash_password("Admin-Password-1234")),
        User(username="admin-b", role="administrator", pw_hash=hash_password("Admin-Password-1234")),
        User(username="reader", role="readonly", pw_hash=hash_password("Reader-Password-1234")),
    ]
    with sessions() as db:
        db.add_all(users)
        db.commit()
        tokens = {user.username: make_token(user) for user in users}

    def isolated_db():
        with sessions() as db:
            yield db

    previous = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = isolated_db
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield client, sessions, tokens
    finally:
        client.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)
        engine.dispose()


def test_admin_user_lists_are_paginated_and_searchable(admin_platform):
    client, _, tokens = admin_platform
    headers = {"Authorization": f"Bearer {tokens['admin-a']}"}

    first = client.get("/api/users?page=1&size=1", headers=headers).json()
    assert first["total"] == 3 and first["page"] == 1 and len(first["items"]) == 1
    last = client.get("/api/users?page=99&size=1", headers=headers).json()
    assert last["page"] == 3 and len(last["items"]) == 1
    found = client.get("/api/users?q=reader", headers=headers).json()
    assert found["total"] == 1 and found["items"][0]["username"] == "reader"
    assert client.get("/api/users?page=1&size=201", headers=headers).status_code == 422
    reader_headers = {"Authorization": f"Bearer {tokens['reader']}"}
    assert client.get("/api/users", headers=reader_headers).status_code == 403
    assert client.delete("/api/users/1", headers=reader_headers).status_code == 403
    assert client.get("/api/audit", headers=reader_headers).status_code == 403
    assert client.get("/api/audit").status_code == 401


def test_concurrent_admin_changes_cannot_remove_the_final_admin(admin_platform):
    client, sessions, tokens = admin_platform

    def demote(token, target):
        return client.patch(f"/api/users/{target}", headers={"Authorization": f"Bearer {token}"},
                            json={"role": "analyst"})

    with sessions() as db:
        admin_a = db.query(User).filter_by(username="admin-a").one().id
        admin_b = db.query(User).filter_by(username="admin-b").one().id
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda pair: demote(*pair), [
            (tokens["admin-a"], admin_b), (tokens["admin-b"], admin_a),
        ]))

    assert sum(response.status_code == 200 for response in responses) == 1
    with sessions() as db:
        assert db.query(User).filter_by(role="administrator", active=True).count() == 1


def test_admin_can_delete_user_and_recreated_account_does_not_restore_old_token(admin_platform):
    client, sessions, tokens = admin_platform
    admin_headers = {"Authorization": f"Bearer {tokens['admin-a']}"}
    old_headers = {"Authorization": f"Bearer {tokens['reader']}"}
    with sessions() as db:
        reader = db.query(User).filter_by(username="reader").one()
        reader_id = reader.id
        admin_id = db.query(User).filter_by(username="admin-a").one().id

    deleted = client.delete(f"/api/users/{reader_id}", headers=admin_headers)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] == {"id": reader_id, "username": "reader"}
    assert client.get("/api/auth/me", headers=old_headers).status_code == 401
    assert client.delete(f"/api/users/{reader_id}", headers=admin_headers).status_code == 404
    assert client.delete(f"/api/users/{admin_id}", headers=admin_headers).status_code == 400

    recreated = client.post("/api/users", headers=admin_headers, json={
        "username": "reader", "password": "Reader-Recreated-Password-1", "role": "readonly",
    })
    assert recreated.status_code == 201
    assert client.get("/api/auth/me", headers=old_headers).status_code == 401
    login = client.post("/api/auth/login", json={
        "username": "reader", "password": "Reader-Recreated-Password-1",
    })
    assert login.status_code == 200
    assert client.get("/api/auth/me", headers={
        "Authorization": f"Bearer {login.json()['token']}",
    }).status_code == 200
    events = client.get("/api/audit?user=admin-a&action=user.delete", headers=admin_headers).json()["items"]
    assert events and events[0]["resource"] == f"user:{reader_id}"
    assert events[0]["detail"]["username"] == "reader"


def test_concurrent_admin_deletions_leave_one_active_admin(admin_platform):
    client, sessions, tokens = admin_platform
    with sessions() as db:
        ids = {user.username: user.id for user in db.query(User).filter(User.role == "administrator")}

    def delete(token, target):
        return client.delete(f"/api/users/{target}", headers={"Authorization": f"Bearer {token}"})

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda pair: delete(*pair), [
            (tokens["admin-a"], ids["admin-b"]), (tokens["admin-b"], ids["admin-a"]),
        ]))

    assert sum(response.status_code == 200 for response in responses) == 1
    with sessions() as db:
        assert db.query(User).filter_by(role="administrator", active=True).count() == 1


def test_password_change_revokes_existing_tokens_and_audits_without_secrets(admin_platform):
    client, sessions, tokens = admin_platform
    with sessions() as db:
        reader_id = db.query(User).filter_by(username="reader").one().id
    admin_headers = {"Authorization": f"Bearer {tokens['admin-a']}"}
    old_headers = {"Authorization": f"Bearer {tokens['reader']}"}

    response = client.patch(f"/api/users/{reader_id}", headers=admin_headers,
                            json={"password": "Reader-New-Password-12"})
    assert response.status_code == 200 and response.json()["sessions_revoked"]
    assert client.get("/api/auth/me", headers=old_headers).status_code == 401
    login = client.post("/api/auth/login", json={"username": "reader", "password": "Reader-New-Password-12"})
    assert login.status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {login.json()['token']}"}).status_code == 200

    events = client.get("/api/audit?user=admin-a&action=user.update", headers=admin_headers).json()["items"]
    assert events and events[0]["detail"]["password_changed"] is True
    assert "Reader-New-Password-12" not in str(events[0]["detail"])
    assert safe_audit_detail({"nested": [{"client_secret": "hidden", "password_changed": True}]}) == {
        "nested": [{"client_secret": "[redacted]", "password_changed": True}],
    }


def test_user_change_and_audit_event_roll_back_together(admin_platform, monkeypatch):
    client, sessions, tokens = admin_platform

    def failed_audit(db, user, action, resource="", detail=None, request=None):
        db.add(AuditLog(user="admin-a", action=action, resource=resource, detail=detail or {}))
        raise RuntimeError("audit sink failure")

    monkeypatch.setattr(api_module, "audit", failed_audit)
    response = client.post("/api/users", headers={"Authorization": f"Bearer {tokens['admin-a']}"},
                           json={"username": "never-created", "password": "Never-Created-Password-1",
                                 "role": "readonly"})
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal Server Error"
    assert response.headers.get("x-request-id")
    with sessions() as db:
        assert db.query(User).filter_by(username="never-created").count() == 0
        assert db.query(AuditLog).count() == 0


def test_audit_list_paginates_and_health_exposes_only_readiness(admin_platform):
    client, sessions, tokens = admin_platform
    with sessions() as db:
        for action in ("user.create", "integration.update", "user.update"):
            audit(db, "admin-a", action, "test", {"ok": True})
        db.commit()
    headers = {"Authorization": f"Bearer {tokens['admin-a']}"}

    first = client.get("/api/audit?page=1&size=1", headers=headers).json()
    assert first["total"] == 3 and len(first["items"]) == 1
    assert client.get("/api/audit?user=admin-a&action=user.", headers=headers).json()["total"] == 2
    assert client.get("/api/audit?size=201", headers=headers).status_code == 422
    assert client.get("/api/audit?page=99&size=1", headers=headers).json()["page"] == 3
    health = client.get("/api/health").json()
    assert set(health) == {"status"}


def test_manual_observation_submission_is_audited(admin_platform):
    client, _, tokens = admin_platform
    headers = {"Authorization": f"Bearer {tokens['admin-a']}"}

    response = client.post("/api/observations", headers=headers, json={
        "observations": [{"identifiers": {"ip": "192.0.2.45"}, "attributes": {"name": "audit-test-host"}}],
    })
    assert response.status_code == 202
    events = client.get("/api/audit?action=observation.submit", headers=headers).json()["items"]
    assert events and events[0]["detail"]["count"] == 1


def test_unexpected_errors_are_safe_and_correlated(admin_platform, monkeypatch):
    client, _, tokens = admin_platform

    def fail(_db):
        raise RuntimeError("database password leaked")

    monkeypatch.setattr(api_module.services, "overview", fail)
    response = client.get("/api/overview", headers={"Authorization": f"Bearer {tokens['admin-a']}"})
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal Server Error"
    assert "database password leaked" not in response.text
    assert response.headers["x-request-id"] == response.json()["request_id"]


def test_migration_adds_session_version_to_existing_user_table(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/legacy.db")
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(64) NOT NULL UNIQUE, "
            "pw_hash VARCHAR(256) NOT NULL, role VARCHAR(24) NOT NULL, active BOOLEAN, "
            "created_at DATETIME, last_login DATETIME)"
        )

    upgrade(engine)
    columns = {column["name"] for column in inspect(engine).get_columns("users")}
    assert "session_version" in columns
    engine.dispose()
