from datetime import datetime, timezone
import sqlite3
import re

from app import db
from app.detection.brute_force import RULES
from app.detection.risk import hybrid_risk_score
from app.models import Alert, Application, ManagedIP, Organization, User
from migrate_v5 import migrate
from test_enterprise import login, register
from test_security_and_migration import event, integrate


def test_same_username_failures_from_different_ips_raise_one_scoped_rule(client, app):
    register(client)
    login(client)
    _, key = integrate(client, "User target site")
    for index in range(10):
        response = event(
            client, key, username="target-account", success=False,
            ip_address=f"192.0.2.{index + 1}", timestamp="2025-01-02T10:05:00Z",
            event_id=f"user-burst-{index}",
        )
        assert response.status_code == 201
    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_login_username_burst").one()
        assert alert.event_count == 10
        assert alert.source_ip is None
        assert alert.username == "target-account"


def test_detection_rules_are_centralized_and_keep_minute_thresholds():
    assert RULES["failed_login_burst"]["window_seconds"] == 60
    assert RULES["failed_login_burst"]["failed_login_threshold"] == 10
    assert RULES["failed_login_user_spray"]["distinct_username_threshold"] == 5
    assert RULES["failed_login_username_burst"]["failed_login_threshold"] == 10


def test_model_probability_only_adjusts_rule_score_within_bounded_range():
    baseline = hybrid_risk_score("failed_login_burst", 10, 1)
    high_confidence = hybrid_risk_score("failed_login_burst", 10, 1, "brute_force", 0.99)
    assert baseline == 55
    assert high_confidence <= baseline + 12
    assert high_confidence != round(0.99 * 100)


def test_ip_management_is_company_scoped_and_records_do_not_claim_firewall_action(app):
    first, second = app.test_client(), app.test_client()
    register(first, "IP Company One", "ipadmin1", "ip1@example.com")
    login(first, "ipadmin1")
    register(second, "IP Company Two", "ipadmin2", "ip2@example.com")
    login(second, "ipadmin2")

    created = first.post("/api/ip-management", json={
        "ip_address": "203.0.113.5", "action": "blocklist", "reason": "Investigation",
    })
    watched = first.post("/api/ip-management", json={"ip_address": "203.0.113.6", "action": "watch"})
    assert created.status_code == 201
    assert watched.status_code == 201
    entry_id = created.json["id"]
    assert b"does not" not in first.get("/ip-management").data.lower()
    assert b"firewall" in first.get("/ip-management").data.lower()
    assert second.patch(f"/api/ip-management/{entry_id}", json={"is_active": False}).status_code == 404
    second_page = second.get("/ip-management")
    assert second_page.status_code == 200
    assert b"203.0.113.5" not in second_page.data
    with app.app_context():
        item = db.session.get(ManagedIP, entry_id)
        assert item.ip_address == "203.0.113.5"
        assert db.session.get(ManagedIP, watched.json["id"]).action == "watch"
        assert item.is_active is True
        assert Organization.query.count() == 2


def test_ip_management_rejects_invalid_address(client):
    register(client)
    login(client)
    response = client.post("/api/ip-management", json={"ip_address": "not-an-ip"})
    assert response.status_code == 400


def test_ip_management_write_api_requires_csrf(client, app, monkeypatch):
    register(client)
    login(client)
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    page = client.get("/ip-management")
    token = re.search(rb'<meta name="csrf-token" content="([^"]+)', page.data)[1].decode()
    payload = {"ip_address": "203.0.113.8", "action": "watch"}
    assert client.post("/api/ip-management", json=payload).status_code == 400
    assert client.post("/api/ip-management", json=payload, headers={"X-CSRFToken": token}).status_code == 201


def test_reports_and_csv_export_are_available_for_authenticated_company(client, app):
    register(client)
    login(client)
    _, key = integrate(client, "Report site")
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    assert event(client, key, success=False, timestamp=timestamp, username="=formula", event_id="report-1").status_code == 201
    page = client.get("/reports")
    assert page.status_code == 200
    assert "En çok başarısız giriş yapılan IP".encode("utf-8") in page.data
    report = client.get("/reports/export.csv")
    assert report.status_code == 200
    assert report.mimetype == "text/csv"
    assert b"'=formula" in report.data


def test_reports_do_not_include_another_company_events(app):
    first, second = app.test_client(), app.test_client()
    register(first, "Report Company One", "reportone", "report1@example.com")
    login(first, "reportone")
    _, first_key = integrate(first, "Report site one")
    register(second, "Report Company Two", "reporttwo", "report2@example.com")
    login(second, "reporttwo")
    _, second_key = integrate(second, "Report site two")
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    event(first, first_key, success=False, timestamp=timestamp, ip_address="192.0.2.11", event_id="report-own")
    event(second, second_key, success=False, timestamp=timestamp, ip_address="192.0.2.22", event_id="report-other")
    today = timestamp[:10]

    response = first.get("/reports", query_string={"from": today, "to": today})

    assert response.status_code == 200
    assert b"192.0.2.11" in response.data
    assert b"192.0.2.22" not in response.data


def test_soc_rules_and_model_pages_show_real_status(client):
    register(client)
    login(client)
    assert client.get("/rules").status_code == 200
    assert client.get("/ai-model").status_code == 200
    assert client.get("/page/reports").status_code == 302


def test_all_nine_soc_pages_are_reachable_for_an_admin(client, monkeypatch):
    register(client)
    login(client)
    monkeypatch.setattr("app.dashboard.routes.model_is_available", lambda: False)
    for path in ("/", "/events", "/integrations", "/alerts", "/reports",
                 "/ip-management", "/rules", "/ai-model", "/settings"):
        assert client.get(path).status_code == 200, path


def test_live_events_api_is_sorted_newest_first_and_returns_render_fields(client, app):
    register(client)
    login(client)
    _, key = integrate(client, "Live event app")
    event(client, key, username="older", success=True, timestamp="2026-11-28T10:00:00Z", event_id="live-old")
    event(client, key, username="newer", success=False, timestamp="2026-11-28T10:01:00Z", event_id="live-new")
    response = client.get("/api/events")
    assert response.status_code == 200
    assert [row["username"] for row in response.json["events"]] == ["newer", "older"]
    assert {"timestamp", "application", "username", "ip_address", "success"} <= response.json["events"][0].keys()


def test_settings_page_is_admin_only_and_profile_fields_are_saved(client, app):
    register(client)
    login(client)
    page = client.get("/settings")
    assert page.status_code == 200
    assert "Bildirim kanalları".encode() in page.data
    response = client.post("/settings", data={
        "full_name": "Updated Admin", "email": "updated@example.com",
    })
    assert response.status_code == 302
    with app.app_context():
        account = User.query.filter_by(username="admina").one()
        assert account.full_name == "Updated Admin"
        assert account.email == "updated@example.com"


def test_settings_reject_duplicate_email(client, app):
    register(client)
    login(client)
    with app.app_context():
        other = User(organization_id=User.query.one().organization_id,
                     full_name="Other admin", username="otheradmin", email="other@example.com")
        other.set_password("OtherPass123")
        db.session.add(other)
        db.session.commit()
    response = client.post("/settings", data={
        "full_name": "Admin Name", "email": "other@example.com",
    })
    assert response.status_code == 200
    assert "başka bir hesapta".encode("utf-8") in response.data
    with app.app_context():
        assert User.query.filter_by(username="admina").one().email == "admina@example.com"


def test_non_admin_cannot_open_settings(client):
    register(client)
    login(client)
    with client.application.app_context():
        User.query.one().role = "member"
        db.session.commit()
    assert client.get("/settings").status_code == 403


def test_settings_profile_update_requires_csrf(client, app, monkeypatch):
    register(client)
    login(client)
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    page = client.get("/settings")
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)', page.data)[1].decode()
    values = {"full_name": "New Admin", "email": "new-admin@example.com"}
    assert client.post("/settings", data=values).status_code == 400
    assert client.post("/settings", data=values | {"csrf_token": token}).status_code == 302


def test_integration_setup_guide_is_open_and_documents_both_event_results(client):
    register(client)
    login(client)
    integrate(client, "Guide app")
    response = client.get("/integrations")
    assert response.status_code == 200
    assert b'<details class="card integration-card integration-guide" id="setup-guide" open>' in response.data
    assert b'"success": true' in response.data
    assert b'"success": false' in response.data
    assert b"Authorization: Bearer" in response.data
    assert b"AUTHSHIELD_API_KEY" in response.data


def test_dashboard_chart_data_uses_company_events_and_reports_empty_state(client, app):
    register(client)
    login(client)
    empty_page = client.get("/")
    assert b"Son 24 saatte g\xc3\xb6sterilecek giri\xc5\x9f olay\xc4\xb1 yok" in empty_page.data
    _, key = integrate(client, "Chart app")
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    event(client, key, success=True, timestamp=timestamp, event_id="chart-success")
    event(client, key, success=False, timestamp=timestamp, event_id="chart-failure")
    stats = client.get("/api/dashboard-stats").json
    assert len(stats["labels"]) == 24
    assert sum(stats["success_series"]) == 1
    assert sum(stats["failed_series"]) == 1
    assert stats["has_chart_data"] is True
    assert stats["has_success_data"] is True
    assert stats["has_failed_data"] is True


def test_ai_page_displays_dynamic_evaluation_and_feature_names(client, monkeypatch):
    register(client)
    login(client)
    import app.dashboard.routes as routes
    monkeypatch.setattr(routes, "model_is_available", lambda: True)
    monkeypatch.setattr(routes, "evaluate_model", lambda: {
        "accuracy": 0.91, "precision": 0.92, "recall": 0.93, "f1": 0.925,
        "confusion_matrix": [[90, 10], [7, 93]], "samples": 200,
    })
    page = client.get("/ai-model")
    assert page.status_code == 200
    assert b"0.9100" in page.data and b"0.9200" in page.data
    assert b"Confusion matrix" in page.data
    assert "Başarısız giriş sayısı".encode("utf-8") in page.data


def test_v5_migration_backs_up_and_preserves_existing_alert_rows(tmp_path):
    path = tmp_path / "phase-four.db"
    # Use a separate app with a file-backed SQLite database for migration testing.
    from app import create_app
    file_app = create_app({"TESTING": True, "SECRET_KEY": "test-only-key",
                           "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}", "WTF_CSRF_ENABLED": False})
    with file_app.app_context():
        organization = Organization(name="Migration company")
        db.session.add(organization)
        db.session.flush()
        application = Application(organization_id=organization.id, name="Migration app",
                                  domain="https://migration.test", api_key_hash="m" * 64)
        db.session.add(application)
        db.session.flush()
        alert = Alert(organization_id=organization.id, application_id=application.id,
                      rule_key="failed_login_burst", title="Existing alert", severity="high",
                      status="open", first_event_at=datetime(2026, 1, 1),
                      last_event_at=datetime(2026, 1, 1), event_count=12)
        db.session.add(alert)
        db.session.commit()
        db.engine.dispose()
    with sqlite3.connect(path) as connection:
        connection.execute("DROP INDEX ix_alerts_organization_status_risk")
        connection.execute("ALTER TABLE alerts DROP COLUMN risk_score")
        connection.execute("ALTER TABLE alerts DROP COLUMN ml_probability")
        connection.execute("DROP TABLE managed_ips")
    backup = migrate(path)
    assert backup is not None and backup.is_file()
    with sqlite3.connect(path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(alerts)")}
        assert {"risk_score", "ml_probability"} <= columns
        assert connection.execute("SELECT title, event_count FROM alerts").fetchall() == [("Existing alert", 12)]
        assert connection.execute("SELECT COUNT(*) FROM managed_ips").fetchone() == (0,)
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    with sqlite3.connect(backup) as connection:
        assert connection.execute("SELECT title, event_count FROM alerts").fetchall() == [("Existing alert", 12)]
