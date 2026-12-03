import re
from datetime import datetime

from app import db
from app.models import Alert, Application, Organization, User
from test_enterprise import login, register
from test_security_and_migration import integrate


def _add_alert(app, organization_name, application_name, title):
    with app.app_context():
        organization = Organization.query.filter_by(name=organization_name).one()
        application = Application.query.filter_by(
            organization_id=organization.id, name=application_name
        ).one()
        alert = Alert(
            organization_id=organization.id,
            application_id=application.id,
            rule_key="failed_login_burst",
            title=title,
            description="Test alert",
            severity="high",
            status="open",
            source_ip="192.0.2.10",
            username="target-user",
            first_event_at=datetime(2026, 11, 27, 10, 0),
            last_event_at=datetime(2026, 11, 27, 10, 1),
            event_count=10,
        )
        db.session.add(alert)
        db.session.commit()
        return alert.id


def test_admin_can_open_alerts_for_their_company(client, app):
    assert register(client).status_code == 302
    assert login(client).status_code == 302
    integrate(client, "Company site")
    _add_alert(app, "A Şirketi", "Company site", "Own company alert")

    response = client.get("/alerts")

    assert response.status_code == 200
    assert b"Own company alert" in response.data


def test_alert_list_hides_other_companies_alerts(app):
    first, second = app.test_client(), app.test_client()
    assert register(first, "First company", "firstadmin", "first@example.com").status_code == 302
    assert login(first, "firstadmin").status_code == 302
    integrate(first, "First site")
    assert register(second, "Second company", "secondadmin", "second@example.com").status_code == 302
    assert login(second, "secondadmin").status_code == 302
    integrate(second, "Second site")
    _add_alert(app, "First company", "First site", "First company alert")
    _add_alert(app, "Second company", "Second site", "Second company secret alert")

    response = first.get("/alerts")

    assert response.status_code == 200
    assert b"First company alert" in response.data
    assert b"Second company secret alert" not in response.data


def test_admin_can_mark_own_alert_investigating(client, app):
    register(client)
    login(client)
    integrate(client, "Company site")
    alert_id = _add_alert(app, "A Şirketi", "Company site", "Investigate me")

    response = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "investigating"})

    assert response.status_code == 200
    assert response.json["status"] == "investigating"
    with app.app_context():
        assert db.session.get(Alert, alert_id).status == "investigating"


def test_admin_can_mark_own_alert_resolved(client, app):
    register(client)
    login(client)
    integrate(client, "Company site")
    alert_id = _add_alert(app, "A Şirketi", "Company site", "Resolve me")

    response = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "resolved"})

    assert response.status_code == 200
    assert response.json["status"] == "resolved"
    with app.app_context():
        assert db.session.get(Alert, alert_id).status == "resolved"


def test_invalid_alert_status_returns_400(client, app):
    register(client)
    login(client)
    integrate(client, "Company site")
    alert_id = _add_alert(app, "A Şirketi", "Company site", "Invalid status alert")

    response = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "blocked"})

    assert response.status_code == 400
    with app.app_context():
        assert db.session.get(Alert, alert_id).status == "open"


def test_admin_cannot_change_another_company_alert_by_id(app):
    first, second = app.test_client(), app.test_client()
    register(first, "First company", "firstadmin", "first@example.com")
    login(first, "firstadmin")
    integrate(first, "First site")
    register(second, "Second company", "secondadmin", "second@example.com")
    login(second, "secondadmin")
    integrate(second, "Second site")
    foreign_alert_id = _add_alert(app, "Second company", "Second site", "Foreign alert")

    response = first.patch(
        f"/api/alerts/{foreign_alert_id}/status", json={"status": "resolved"}
    )

    assert response.status_code == 404
    with app.app_context():
        assert db.session.get(Alert, foreign_alert_id).status == "open"


def test_non_admin_cannot_open_alerts_or_update_status(client, app):
    register(client)
    login(client)
    integrate(client, "Company site")
    alert_id = _add_alert(app, "A Şirketi", "Company site", "Admin only alert")
    with app.app_context():
        User.query.filter_by(username="admina").one().role = "member"
        db.session.commit()

    assert client.get("/alerts").status_code == 403
    response = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "resolved"})
    assert response.status_code == 403
    with app.app_context():
        assert db.session.get(Alert, alert_id).status == "open"


def test_unauthenticated_user_cannot_open_alerts(client):
    response = client.get("/alerts")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_status_api_requires_csrf_token_when_csrf_is_enabled(app, client, user, monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    login_page = client.get("/login")
    login_token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', login_page.data)[1].decode()
    login_response = client.post("/login", data={
        "username": "normaluser",
        "password": "StrongPass123",
        "csrf_token": login_token,
    })
    assert login_response.status_code == 302

    with app.app_context():
        account = db.session.get(User, user)
        application = Application(
            organization_id=account.organization_id,
            name="CSRF test app",
            domain="https://csrf.example.com",
            api_key_hash="c" * 64,
            is_active=True,
        )
        db.session.add(application)
        db.session.flush()
        alert = Alert(
            organization_id=account.organization_id,
            application_id=application.id,
            rule_key="failed_login_burst",
            title="CSRF test alert",
            severity="high",
            status="open",
            first_event_at=datetime(2026, 11, 27, 10, 0),
            last_event_at=datetime(2026, 11, 27, 10, 1),
            event_count=10,
        )
        db.session.add(alert)
        db.session.commit()
        alert_id = alert.id

    page = client.get("/alerts")
    page_token = re.search(rb'<meta name="csrf-token" content="([^"]+)"', page.data)[1].decode()
    endpoint = f"/api/alerts/{alert_id}/status"
    rejected = client.patch(endpoint, json={"status": "investigating"})
    accepted = client.patch(
        endpoint,
        json={"status": "investigating"},
        headers={"X-CSRFToken": page_token},
    )

    assert rejected.status_code == 400
    assert accepted.status_code == 200
