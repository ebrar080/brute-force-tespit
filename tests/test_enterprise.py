import hashlib

from app import db
from app.models import Application, LoginEvent, Organization, User


def register(client, company="A Şirketi", username="admina", email="admina@example.com"):
    return client.post("/register", data={
        "company_name": company,
        "full_name": "Ayşe Yılmaz",
        "email": email,
        "username": username,
        "password": "StrongPass123",
        "confirm_password": "StrongPass123",
    })


def login(client, identity="admina", password="StrongPass123"):
    return client.post("/login", data={"username": identity, "password": password})


def test_company_registration_is_persistent(client, app):
    response = register(client)
    assert response.status_code == 302
    with app.app_context():
        organization = Organization.query.filter_by(name="A Şirketi").first()
        user = User.query.filter_by(username="admina").first()
        assert organization is not None
        assert user is not None
        assert user.organization_id == organization.id
        assert user.role == "organization_admin"
        assert user.password_hash != "StrongPass123"


def test_duplicate_username_and_email(client):
    assert register(client).status_code == 302
    response = client.post("/register", data={"company_name": "B Şirketi", "full_name": "Ali Kaya", "email": "admina@example.com", "username": "admina", "password": "StrongPass123", "confirm_password": "StrongPass123"})
    assert response.status_code == 200
    assert b"zaten kullan" in response.data


def test_company_admin_login_by_username_and_email(client):
    register(client)
    assert login(client).status_code == 302
    client.post("/logout")
    assert login(client, "admina@example.com").status_code == 302


def test_application_creation_and_api_key(client, app):
    register(client)
    login(client)
    response = client.post("/integrations", data={"name": "Müşteri Sitesi", "domain": "https://customer.example.com"})
    assert response.status_code == 200
    with app.app_context():
        application = Application.query.filter_by(name="Müşteri Sitesi").first()
        assert application is not None
        assert application.is_active is True
        assert len(application.api_key_hash) == 64


def test_valid_api_key_records_success_and_failure(client, app):
    register(client)
    login(client)
    client.post("/integrations", data={"name": "Müşteri Sitesi", "domain": "https://customer.example.com"})
    with app.app_context():
        application = Application.query.filter_by(name="Müşteri Sitesi").first()
        api_key = "authshield_test_secret"
        application.api_key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        db.session.commit()

    success = client.post("/api/v1/events/login", headers={"Authorization": "Bearer " + api_key}, json={"username": "musteri1", "ip_address": "192.0.2.10", "timestamp": "2026-11-26T12:00:00Z", "success": True})
    failure = client.post("/api/v1/events/login", headers={"Authorization": "Bearer " + api_key}, json={"username": "musteri1", "ip_address": "192.0.2.10", "timestamp": "2026-11-26T12:01:00Z", "success": False})
    assert success.status_code == 201
    assert failure.status_code == 201


def test_invalid_cancelled_and_malformed_api_requests(client, app):
    register(client)
    login(client)
    client.post("/integrations", data={"name": "Site", "domain": "https://site.example.com"})
    with app.app_context():
        application = Application.query.filter_by(name="Site").first()
        api_key = "authshield_cancel_test"
        application.api_key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        db.session.commit()
        application_id = application.id

    assert client.post("/api/v1/events/login", headers={"Authorization": "Bearer invalid"}, json={"username": "u", "ip_address": "127.0.0.1", "timestamp": "2026-11-26T12:00:00Z", "success": True}).status_code == 401
    assert client.post("/api/v1/events/login", headers={"Authorization": "Bearer " + api_key}, json={"username": "u", "ip_address": "not-an-ip", "timestamp": "2026-11-26T12:00:00Z", "success": True}).status_code == 400

    client.post(f"/integrations/{application_id}/cancel")
    assert client.post("/api/v1/events/login", headers={"Authorization": "Bearer " + api_key}, json={"username": "u", "ip_address": "127.0.0.1", "timestamp": "2026-11-26T12:00:00Z", "success": True}).status_code == 401


def test_organization_event_isolation(client, app):
    register(client, "A Şirketi", "admina", "admina@example.com")
    login(client)
    client.post("/integrations", data={"name": "A Sitesi", "domain": "https://a.example.com"})
    with app.app_context():
        app_a = Application.query.filter_by(name="A Sitesi").first()
        app_a.api_key_hash = hashlib.sha256(b"key-a").hexdigest()
        db.session.commit()
        app_a_id = app_a.id

    client.post("/api/v1/events/login", headers={"Authorization": "Bearer key-a"}, json={"username": "a-user", "ip_address": "192.0.2.1", "timestamp": "2026-11-26T12:00:00Z", "success": True})
    client.post("/logout")

    register(client, "B Şirketi", "adminb", "adminb@example.com")
    login(client, "adminb")
    response = client.get("/api/events")
    assert response.status_code == 200
    assert b"a-user" not in response.data


def test_dashboard_statistics_and_persistence(client, app):
    register(client)
    login(client)
    client.post("/integrations", data={"name": "Site", "domain": "https://site.example.com"})
    with app.app_context():
        application = Application.query.filter_by(name="Site").first()
        application.api_key_hash = hashlib.sha256(b"key-stat").hexdigest()
        application.last_event_at = db.func.now()
        db.session.commit()
        application_id = application.id

    client.post("/api/v1/events/login", headers={"Authorization": "Bearer key-stat"}, json={"username": "u1", "ip_address": "198.51.100.1", "timestamp": "2026-11-26T12:00:00Z", "success": True})
    client.post("/api/v1/events/login", headers={"Authorization": "Bearer key-stat"}, json={"username": "u2", "ip_address": "198.51.100.2", "timestamp": "2026-11-26T12:01:00Z", "success": False})

    response = client.get("/api/dashboard-stats")
    assert response.status_code == 200
    data = response.get_json()
    assert data["total"] == 2
    assert data["successful"] == 1
    assert data["failed"] == 1
    assert data["unique_ips"] == 2

    with app.app_context():
        assert db.session.query(LoginEvent).filter_by(application_id=application_id).count() == 2
