import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from app import create_app, db
from app.models import LoginEvent, User
from migrate_v3 import migrate
from test_enterprise import login, register


def integrate(client, name):
    response = client.post("/integrations", data={"name": name, "domain": "https://example.com"})
    key = re.search(rb"<code[^>]*>(authshield_[A-Za-z0-9_-]+)</code>", response.data)
    assert key is not None
    return response, key[1].decode()


def event(client, key, **overrides):
    payload = {
        "username": "example-user", "success": True, "ip_address": "192.0.2.1",
        "timestamp": "2025-01-02T10:05:00Z",
    }
    return client.post("/api/v1/events/login",
                       headers={"Authorization": f"Bearer {key}"}, json=payload | overrides)


def config(uri):
    return {"TESTING": True, "SECRET_KEY": "test-only-key",
            "SQLALCHEMY_DATABASE_URI": uri, "WTF_CSRF_ENABLED": False}


def csrf(response):
    return re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', response.data)[1].decode()


def test_file_sqlite_registration_survives_restart(tmp_path):
    path = tmp_path / "persistent.db"
    settings = config(f"sqlite:///{path}")
    first = create_app(settings)
    assert register(first.test_client()).status_code == 302
    with first.app_context():
        db.engine.dispose()
    assert path.is_file()
    second = create_app(settings)
    client = second.test_client()
    assert login(client).status_code == 302
    assert client.get("/").status_code == 200
    with second.app_context():
        assert db.session.execute(db.text("PRAGMA foreign_keys")).scalar() == 1


def test_existing_phase_two_migration_preserves_events_and_backup(tmp_path):
    path = tmp_path / "phase-two.db"
    settings = config(f"sqlite:///{path}")
    first = create_app(settings)
    client = first.test_client()
    register(client)
    login(client)
    _, key = integrate(client, "First site")
    assert event(client, key).status_code == 201
    with first.app_context():
        db.engine.dispose()
    with closing(sqlite3.connect(path)) as database, database:
        database.execute("DROP INDEX ux_login_events_application_event_id")
        database.execute("ALTER TABLE login_events DROP COLUMN event_id")
        database.execute("DROP TABLE rate_limits")

    backup = migrate(path)
    assert backup.is_file()
    assert migrate(path) is None
    with closing(sqlite3.connect(backup)) as copy:
        assert copy.execute("SELECT username FROM login_events").fetchall() == [("example-user",)]
        assert "event_id" not in {column[1] for column in copy.execute("PRAGMA table_info(login_events)")}
    second = create_app(settings)
    with second.app_context():
        assert LoginEvent.query.one().event_id is None
    assert login(second.test_client()).status_code == 302


def test_two_companies_with_events_are_isolated(app):
    one, two = app.test_client(), app.test_client()
    register(one)
    register(two, "B Company", "adminb", "adminb@example.com")
    login(one)
    login(two, "adminb")
    _, key_one = integrate(one, "First site")
    _, key_two = integrate(two, "Second site")
    assert event(one, key_one, username="user-from-first", event_id="same-id").status_code == 201
    assert event(two, key_two, username="user-from-second", event_id="same-id").status_code == 201

    for client, own, other, other_site in (
        (one, "user-from-first", "user-from-second", b"Second site"),
        (two, "user-from-second", "user-from-first", b"First site"),
    ):
        assert [entry["username"] for entry in client.get("/api/events").json["events"]] == [own]
        assert client.get("/api/events", query_string={"search": other}).json["total"] == 0
        stats = client.get("/api/dashboard-stats").json
        assert stats["total"] == 1
        assert [entry["username"] for entry in stats["recent"]] == [own]
        assert other.encode() not in client.get("/").data
        assert other_site not in client.get("/integrations").data

    for client, foreign_id in ((one, 2), (two, 1)):
        for action in ("reissue", "cancel"):
            assert client.post(f"/integrations/{foreign_id}/{action}").status_code == 404
    assert event(one, key_one).status_code == 201
    assert event(two, key_two).status_code == 201


def test_non_admin_cannot_access_soc_or_integration_operations(app, client):
    register(client)
    login(client)
    integrate(client, "First site")
    with app.app_context():
        User.query.one().role = "member"
        db.session.commit()
    for path in ("/", "/events", "/integrations", "/page/alarms", "/api/events", "/api/dashboard-stats"):
        assert client.get(path).status_code == 403
    for path in ("/integrations", "/integrations/1/reissue", "/integrations/1/cancel"):
        assert client.post(path).status_code == 403


def test_key_visibility_pending_rotation_and_cancellation(client, caplog):
    register(client)
    login(client)
    created, old_key = integrate(client, "Pending site")
    assert "Bağlantı bekleniyor" in created.get_data(as_text=True)
    listed = client.get("/integrations")
    assert b"Pending site" in listed.data
    assert old_key.encode() not in listed.data
    assert b"/integrations/1/cancel" in listed.data
    rotated = client.post("/integrations/1/reissue")
    new_key = re.search(rb"<code[^>]*>(authshield_[A-Za-z0-9_-]+)</code>", rotated.data)[1].decode()
    assert new_key != old_key
    for response, key in ((created, old_key), (rotated, new_key)):
        assert response.cache_control.no_store
        assert key not in response.request.url
        assert "Location" not in response.headers
        assert key not in str(response.headers)
        assert key not in caplog.text
        assert key.encode() not in client.get("/integrations").data
    assert event(client, old_key).status_code == 401
    assert event(client, new_key).status_code == 201
    assert client.post("/integrations/1/cancel").status_code == 302
    assert event(client, new_key).status_code == 401


def test_login_limit_expires(client, monkeypatch):
    import app.security

    class Clock:
        current = 120

        def time(self):
            return self.current

    clock = Clock()
    monkeypatch.setattr(app.security, "time", clock)
    register(client)
    for _ in range(10):
        assert login(client, password="incorrect").status_code == 200
    blocked = login(client)
    assert blocked.status_code == 429
    assert blocked.headers["Retry-After"] == "60"
    clock.current += 60
    assert login(client).status_code == 302


def test_rate_limit_sliding_window_weights_previous_bucket(app, monkeypatch):
    import app.security as security

    class Clock:
        current = 59
        def time(self):
            return self.current

    clock = Clock()
    monkeypatch.setattr(security, "time", clock)
    with app.app_context():
        assert security.consume_limit("sliding", "id", 3, 60) is None
        assert security.consume_limit("sliding", "id", 3, 60) is None
        assert security.consume_limit("sliding", "id", 3, 60) is None
        assert security.consume_limit("sliding", "id", 3, 60) is not None
        clock.current = 90
        assert security.consume_limit("sliding", "id", 3, 60) is None
        assert security.consume_limit("sliding", "id", 3, 60) is None
        assert security.consume_limit("sliding", "id", 3, 60) is not None


def test_csrf_is_required_for_login_registration_and_logout():
    settings = config("sqlite:///:memory:") | {"WTF_CSRF_ENABLED": True}
    client = create_app(settings).test_client()
    fields = {
        "company_name": "Example Company", "full_name": "Example User", "username": "admina",
        "email": "admina@example.com", "password": "StrongPass123", "confirm_password": "StrongPass123",
    }
    assert client.post("/register", data=fields).status_code == 400
    assert client.post("/register", data=fields | {"csrf_token": csrf(client.get("/register"))}).status_code == 302
    assert login(client).status_code == 400
    token = csrf(client.get("/login"))
    assert client.post("/login", data=fields | {"csrf_token": token}).status_code == 302
    assert client.get("/logout").status_code == 405
    assert client.post("/logout").status_code == 400
    assert client.post("/integrations", data={"name": "Site", "domain": "https://example.com"}).status_code == 400
    assert client.post("/logout", data={"csrf_token": csrf(client.get("/"))}).status_code == 302
    assert client.get("/api/events").status_code == 401


def test_event_id_retries_and_validation(client):
    register(client)
    login(client)
    _, key = integrate(client, "First site")
    first = event(client, key, event_id="event-1")
    assert first.status_code == 201
    duplicate = event(client, key, event_id="event-1", timestamp="2025-01-02T13:05:00+03:00")
    assert duplicate.status_code == 200
    assert duplicate.json == {"id": first.json["id"], "status": "duplicate"}
    assert event(client, key, event_id="event-1", success=False).status_code == 409
    assert event(client, key, event_id="").status_code == 400
    assert event(client, key, timestamp="2025-01-02").status_code == 400
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    assert event(client, key, timestamp=future).status_code == 400
    assert event(client, key).status_code == 201
    assert event(client, key).status_code == 201
    assert client.get("/api/events").json["total"] == 3


def test_ingestion_size_limit_without_content_length(client):
    register(client)
    login(client)
    _, key = integrate(client, "First site")
    response = client.post("/api/v1/events/login", content_type="application/json",
                           headers={"Authorization": f"Bearer {key}"},
                           data=b'{"username":"' + b"x" * 17000 + b'"}',
                           environ_overrides={"CONTENT_LENGTH": "", "wsgi.input_terminated": True})
    assert response.status_code == 413
    assert response.is_json


def test_api_limit_shared_across_instances(tmp_path, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr("app.security.time", SimpleNamespace(time=lambda: 120))
    settings = config(f"sqlite:///{tmp_path / 'shared.db'}")
    first = create_app(settings).test_client()
    register(first)
    login(first)
    _, key = integrate(first, "Shared site")
    second = create_app(settings).test_client()
    for client in (first, second):
        for _ in range(30):
            assert event(client, key).status_code == 201
    rejected = event(second, key)
    assert rejected.status_code == 429
    assert rejected.headers["Retry-After"] == "60"


def test_production_config_requires_key_and_disables_debug(monkeypatch):
    import pytest

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("FLASK_DEBUG", "1")
    settings = {"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:", "DEBUG": True}
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(settings | {"SECRET_KEY": ""})
    application = create_app(settings | {"SECRET_KEY": "test-only-production-settings-key"})
    assert application.debug is False
    assert application.config["SESSION_COOKIE_SECURE"] is True


def test_dashboard_hour_bins_and_connection_status(client, monkeypatch):
    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda: datetime(2025, 1, 2, 10, 23))
    register(client)
    login(client)
    _, key = integrate(client, "Dashboard site")
    before = client.get("/api/dashboard-stats").json
    assert before["ingestion_status"] == "Bağlantı bekleniyor"
    assert event(client, key).status_code == 201
    after = client.get("/api/dashboard-stats").json
    assert after["labels"][-1] == "13:00 TRT"
    assert after["success_series"][-1] == 1
    assert after["recent"][0]["timestamp"] == "02.01.2025 13:05:00"
    assert after["connected_apps"] == 1
    assert after["ingestion_status"] == "Olay alındı"
    assert after["database_status"] == "Çevrimiçi"
