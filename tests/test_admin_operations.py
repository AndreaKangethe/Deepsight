from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base, get_db
from app.main import app
from app.models import BackgroundJob, Setting, Source, WebhookDelivery
from app.security import hash_password, make_token
from fastapi.testclient import TestClient


@contextmanager
def _client(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/operations.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as db:
        from app.models import User
        user = User(username="ops-admin", role="administrator", pw_hash=hash_password("Ops-Password-12345"))
        reader = User(username="ops-reader", role="readonly", pw_hash=hash_password("Ops-Reader-12345"))
        db.add_all([user, reader])
        db.commit()
        tokens = {"admin": make_token(user), "reader": make_token(reader)}

    def isolated_db():
        with sessions() as db:
            yield db

    previous = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = isolated_db
    client = TestClient(app, raise_server_exceptions=False)
    client.headers["Authorization"] = f"Bearer {tokens['admin']}"
    try:
        yield client, sessions, tokens
    finally:
        client.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)
        engine.dispose()


def test_admin_settings_scheduler_pause_and_role_boundary(tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "scheduler_enabled", True)
    with _client(tmp_path) as (client, _, tokens):
        reader = {"Authorization": f"Bearer {tokens['reader']}"}
        assert client.get("/api/system/settings", headers=reader).status_code == 403
        assert client.put("/api/system/scheduler", headers=reader, json={"paused": True}).status_code == 403
        settings_response = client.get("/api/system/settings")
        assert settings_response.status_code == 200
        assert "assessment_age_hours" in settings_response.json()["editable"]
        assert "database_engine" in settings_response.json()["environment_managed"]
        paused = client.put("/api/system/scheduler", json={"paused": True})
        assert paused.status_code == 200 and paused.json()["paused"] is True
        assert client.get("/api/system/settings").json()["editable"]["scheduler_paused"] is True
        monkeypatch.setattr(settings, "scheduler_enabled", False)
        assert client.put("/api/system/scheduler", json={"paused": False}).status_code == 409


def test_admin_can_retry_failed_job_once_and_errors_are_redacted(tmp_path):
    with _client(tmp_path) as (client, sessions, tokens):
        reader = {"Authorization": f"Bearer {tokens['reader']}"}
        assert client.get("/api/jobs", headers=reader).status_code == 403
        with sessions() as db:
            failed = BackgroundJob(kind="maintenance", status="failed", attempts=3, error="secret-url",
                                   active_key=None, requested_by="ops-admin")
            conflict = BackgroundJob(kind="kev", status="failed", attempts=3, active_key=None)
            active = BackgroundJob(kind="kev", status="queued", active_key="kev:0")
            db.add_all([failed, conflict, active])
            db.commit()
            failed_id, conflict_id = failed.id, conflict.id
        rows = client.get("/api/jobs").json()
        failed_row = next(row for row in rows if row["id"] == failed_id)
        assert failed_row["error"] == "Job failed; check server logs."
        assert "secret-url" not in str(failed_row)
        assert client.post(f"/api/jobs/{failed_id}/retry").json()["status"] == "queued"
        assert client.post(f"/api/jobs/{failed_id}/retry").status_code == 409
        assert client.post(f"/api/jobs/{conflict_id}/retry").status_code == 409
        assert client.post("/api/jobs/999999/retry").status_code == 404


def test_admin_can_retry_failed_webhook_delivery(tmp_path):
    with _client(tmp_path) as (client, sessions, tokens):
        reader = {"Authorization": f"Bearer {tokens['reader']}"}
        assert client.get("/api/webhooks/deliveries", headers=reader).status_code == 403
        assert client.post("/api/webhooks/dispatch", headers=reader).status_code == 403
        with sessions() as db:
            source = Source(name="retry-webhook", kind="outbound_webhook", enabled=True)
            db.add(source)
            db.flush()
            delivery = WebhookDelivery(event_key="retry-event", source_id=source.id, status="failed",
                                       attempts=5, error="sensitive response")
            db.add(delivery)
            db.commit()
            delivery_id = delivery.id
        listed = client.get("/api/webhooks/deliveries").json()
        row = next(item for item in listed if item["id"] == delivery_id)
        assert row["source_name"] == "retry-webhook"
        assert row["error"] == "Delivery failed; check server logs."
        assert "sensitive response" not in str(row)
        assert client.post(f"/api/webhooks/deliveries/{delivery_id}/retry").json()["status"] == "pending"
        assert client.post(f"/api/webhooks/deliveries/{delivery_id}/retry").status_code == 409
        assert client.post("/api/webhooks/deliveries/999999/retry").status_code == 404


def test_scheduler_pause_stops_scheduled_dispatch(monkeypatch, tmp_path):
    from app import jobs, main

    engine = create_engine(f"sqlite:///{tmp_path}/scheduler.db")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as db:
        db.add(Setting(key="scheduler_paused", value=True))
        db.commit()

    @contextmanager
    def session_scope():
        with sessions() as db:
            yield db

    class StopAfterTick:
        def __init__(self):
            self.waited = False

        def is_set(self):
            return self.waited

        def wait(self, _seconds):
            self.waited = True
            return True

    queued = []
    monkeypatch.setattr(main, "session_scope", session_scope)
    monkeypatch.setattr(main, "_stop", StopAfterTick())
    monkeypatch.setattr(jobs, "enqueue", lambda *args, **kwargs: queued.append(args))
    try:
        main.scheduler_loop()
        assert queued == []
        with sessions() as db:
            assert db.get(Setting, "scheduler_heartbeat") is not None
    finally:
        engine.dispose()
