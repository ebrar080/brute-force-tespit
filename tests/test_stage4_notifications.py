import pytest

from app import db
from app.models import ManagedIP
from app.notifications import decrypt_secret, encrypt_secret, validate_webhook_target
from test_enterprise import login, register
from test_security_and_migration import integrate


def test_webhook_secret_encryption_round_trip_and_ssrf_rejection(app):
    with app.app_context():
        secret = "one-time-hook-signing-key"
        encrypted = encrypt_secret(secret, app.config["SECRET_KEY"])
        assert encrypted != secret
        assert decrypt_secret(encrypted, app.config["SECRET_KEY"]) == secret
        with pytest.raises(ValueError):
            validate_webhook_target("https://127.0.0.1/hook")


def test_blocklist_api_is_scoped_to_application_company(app):
    first, second = app.test_client(), app.test_client()
    register(first, "Blocklist first", "blockfirst", "blockfirst@example.com")
    register(second, "Blocklist second", "blocksecond", "blocksecond@example.com")
    login(first, "blockfirst")
    login(second, "blocksecond")
    _, first_key = integrate(first, "Blocklist first app")
    _, second_key = integrate(second, "Blocklist second app")
    with app.app_context():
        from app.models import Organization
        first_org = Organization.query.filter_by(name="Blocklist first").one()
        second_org = Organization.query.filter_by(name="Blocklist second").one()
        db.session.add_all([
            ManagedIP(organization_id=first_org.id, ip_address="203.0.113.10", action="blocklist", reason="first", is_active=True),
            ManagedIP(organization_id=second_org.id, ip_address="198.51.100.10", action="blocklist", reason="second", is_active=True),
        ])
        db.session.commit()
    response = first.get("/api/v1/blocklist", headers={"Authorization": "Bearer " + first_key})
    assert response.status_code == 200
    assert [item["ip_address"] for item in response.json["items"]] == ["203.0.113.10"]
    second_response = second.get("/api/v1/blocklist", headers={"Authorization": "Bearer " + second_key})
    assert [item["ip_address"] for item in second_response.json["items"]] == ["198.51.100.10"]
