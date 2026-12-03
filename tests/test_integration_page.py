from datetime import datetime, timedelta

import pytest

from app import create_app, db
from app.dashboard.utils import format_tr
from app.models import Application, LoginEvent, User
from test_enterprise import login, register
from test_security_and_migration import config, event, integrate


def test_integration_status_tracks_recorded_events(app, client, monkeypatch):
    now = datetime(2026, 11, 26, 10, 0)
    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda: now)
    assert register(client).status_code == 302
    assert login(client).status_code == 302
    response, key = integrate(client, "Company site")
    assert 'data-check-url="/api/integrations/1/status"' in response.get_data(as_text=True)
    status_url = "/api/integrations/1/status"

    # Application metadata alone cannot establish a connection.
    with app.app_context():
        Application.query.one().last_event_at = now
        db.session.commit()
    assert client.get(status_url).json == {
        "label": "Bağlantı bekleniyor", "badge": "badge-warning",
        "event_count": 0, "last_received": "-",
    }
    assert event(client, key, event_id="first", success=False).status_code == 201
    assert event(client, key, event_id="first", success=False).status_code == 200
    assert event(client, key, event_id="second").status_code == 201
    with app.app_context():
        last_received = db.session.query(db.func.max(LoginEvent.received_at)).scalar()
    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda: last_received)
    status = client.get(status_url)
    assert status.cache_control.no_store
    assert status.json["label"] == "Veri alınıyor"
    assert status.json["event_count"] == 2
    assert status.json["last_received"] == format_tr(last_received)
    received_at = status.json["last_received"]
    assert received_at in client.get("/integrations").get_data(as_text=True)

    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda: last_received + timedelta(hours=24))
    stale = client.get(status_url).json
    assert stale["label"] == "Uzun süredir veri alınmadı"
    assert stale["last_received"] == received_at
    assert client.post("/integrations/1/cancel").status_code == 302
    disabled = client.get(status_url).json
    assert disabled["label"] == "Entegrasyon devre dışı"
    assert disabled["event_count"] == 2


def test_integration_status_requires_admin_in_own_company(app):
    one, two = app.test_client(), app.test_client()
    assert one.get("/api/integrations/1/status").status_code == 401
    register(one)
    register(two, "Second company", "secondadmin", "second@example.com")
    login(one)
    login(two, "secondadmin")
    _, key = integrate(one, "First site")
    integrate(two, "Second site")
    assert event(one, key).status_code == 201
    assert two.get("/api/integrations/1/status").status_code == 404
    assert one.get("/api/integrations/2/status").status_code == 404
    assert two.get("/api/integrations/2/status").json["event_count"] == 0
    with app.app_context():
        User.query.filter_by(username="admina").one().role = "member"
        db.session.commit()
    assert one.get("/api/integrations/1/status").status_code == 403


@pytest.mark.parametrize(("configured", "expected"), [
    ("", "http://127.0.0.1:5000/api/v1/events/login"),
    ("https://soc.example.com/", "https://soc.example.com/api/v1/events/login"),
    ("https://soc.example.com/api/v1/events/login", "https://soc.example.com/api/v1/events/login"),
])
def test_public_endpoint_and_setup_guide(configured, expected, monkeypatch):
    monkeypatch.setenv("AUTHSHIELD_PUBLIC_API_URL", configured)
    settings = config("sqlite:///:memory:") | {"SERVER_NAME": "untrusted.example"}
    client = create_app(settings).test_client()
    register(client)
    login(client)
    page = client.get("/integrations").get_data(as_text=True)
    assert f'id="integration-endpoint">{expected}</code>' in page
    assert f"POST {expected}" in page
    assert 'data-copy="integration-endpoint"' in page
    assert "Authorization: Bearer" in page
    assert "Environment Variables" in page
    assert "timeout=(2, 4)" in page


def test_configured_endpoint_rejects_url_credentials(monkeypatch):
    monkeypatch.setenv("AUTHSHIELD_PUBLIC_API_URL", "https://secret@example.com")
    with pytest.raises(RuntimeError, match="AUTHSHIELD_PUBLIC_API_URL"):
        create_app(config("sqlite:///:memory:"))


def test_key_only_revealed_in_matching_detail_card(client):
    register(client)
    login(client)
    _, first_key = integrate(client, "First site")
    created, second_key = integrate(client, "Second site")
    page = created.get_data(as_text=True)
    assert first_key not in page
    assert page.count(second_key) == 1
    assert second_key in page.split("<h2>Second site</h2>", 1)[1].split("</article>", 1)[0]
    listed = client.get("/integrations").get_data(as_text=True)
    assert listed.count("Maskelenmiş API anahtarı") == 2
    assert second_key not in listed
    assert second_key not in str(created.headers)
