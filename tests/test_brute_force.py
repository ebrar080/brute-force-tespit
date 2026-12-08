from datetime import datetime

from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import db
from app.models import Alert, Application, LoginEvent, Organization, OrganizationRuleSetting
from test_enterprise import login, register
from test_security_and_migration import event, integrate


def test_nine_failed_logins_do_not_create_an_alert(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")

    for index in range(9):
        response = event(client, api_key, success=False, event_id=f"failed-{index}")
        assert response.status_code == 201

    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_early_warning", status="open").count() == 1


def test_four_failed_logins_do_not_create_early_warning(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Below warning site")
    for index in range(4):
        assert event(client, api_key, success=False, event_id=f"below-warning-{index}").status_code == 201
    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_early_warning").count() == 0


def test_known_bad_ip_does_not_raise_early_warning_above_medium(client, app, monkeypatch):
    register(client)
    login(client)
    _, api_key = integrate(client, "Known bad warning site")
    with app.app_context():
        application = Application.query.filter_by(name="Known bad warning site").one()
        for key in ("failed_login_burst", "failed_login_flood"):
            db.session.add(OrganizationRuleSetting(organization_id=application.organization_id,
                rule_key=key, enabled=False, failed_login_threshold=10, window_seconds=60))
        db.session.commit()
    monkeypatch.setattr("app.detection.brute_force.is_known_bad_ip", lambda _address: True)
    for index in range(25):
        assert event(client, api_key, success=False, event_id=f"known-bad-{index}").status_code == 201
    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_login_early_warning", status="open").one()
        assert alert.risk_score <= 59
        assert alert.severity == "medium"


def test_tenth_failed_login_creates_alert_with_event_count_ten(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")

    for index in range(10):
        response = event(client, api_key, success=False, event_id=f"failed-{index}")
        assert response.status_code == 201

    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_login_burst").one()
        assert alert.status == "open"
        assert alert.event_count == 10


def test_successful_logins_do_not_contribute_to_failure_threshold(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")

    for index in range(9):
        assert event(client, api_key, success=False, event_id=f"failed-{index}").status_code == 201
    for index in range(5):
        assert event(client, api_key, success=True, event_id=f"success-{index}").status_code == 201

    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_early_warning", status="open").count() == 1

    assert event(client, api_key, success=False, event_id="failed-9").status_code == 201
    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_login_burst").one()
        assert alert.event_count == 10


def test_continuing_attack_updates_one_open_alert(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")

    for index in range(12):
        assert event(client, api_key, success=False, event_id=f"failed-{index}").status_code == 201

    with app.app_context():
        rule_alerts = Alert.query.filter(Alert.rule_key != "ml_random_forest", Alert.status == "open").all()
        assert len(rule_alerts) == 2
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().event_count == 12


def test_tiered_ip_alerts_keep_only_strongest_open_alert(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Tiered warning site")
    for index in range(25):
        assert event(client, api_key, success=False, event_id=f"tier-{index}").status_code == 201
    with app.app_context():
        tier_alerts = Alert.query.filter(Alert.rule_key.in_(("failed_login_early_warning", "failed_login_burst", "failed_login_flood"))).all()
        open_tiers = [alert for alert in tier_alerts if alert.status == "open"]
        assert len(open_tiers) == 1
        assert open_tiers[0].rule_key == "failed_login_flood"


def test_recent_early_warning_updates_despite_stale_burst_and_ml_reuses_it(
    client, app, monkeypatch,
):
    register(client)
    login(client)
    _, api_key = integrate(client, "Stale tier alert site")
    with app.app_context():
        application = Application.query.filter_by(name="Stale tier alert site").one()
        stale_time = datetime(2025, 1, 2, 10, 0)
        db.session.add(Alert(
            organization_id=application.organization_id,
            application_id=application.id,
            rule_key="failed_login_burst",
            title="Eski burst alarmı",
            description="Önceki saldırı penceresi.",
            severity="high",
            status="open",
            source_ip="192.0.2.1",
            username="example-user",
            first_event_at=stale_time,
            last_event_at=stale_time,
            event_count=10,
            risk_score=70,
        ))
        db.session.commit()

    monkeypatch.setattr(
        "app.ai.detection.predict_event",
        lambda _features: {"class": "brute_force", "probability": 0.9, "explanation": {}},
    )
    for index in range(8):
        assert event(client, api_key, success=False, event_id=f"stale-tier-{index}").status_code == 201

    with app.app_context():
        warnings = Alert.query.filter_by(rule_key="failed_login_early_warning").all()
        assert len(warnings) == 1
        assert warnings[0].status == "open"
        assert warnings[0].event_count == 8
        assert warnings[0].ml_probability == 0.9
        stale_burst = Alert.query.filter_by(rule_key="failed_login_burst").one()
        assert stale_burst.status == "open"


def test_rules_page_lists_tiered_thresholds_and_rationale(client):
    register(client)
    login(client)
    page = client.get("/rules")
    assert page.status_code == 200
    assert b"failed_login_early_warning" in page.data
    assert b"failed_login_burst" in page.data
    assert b"failed_login_flood" in page.data
    assert "Eşik gerekçesi".encode() in page.data


def test_failed_logins_followed_by_success_create_critical_takeover_alert(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Takeover site")
    for index in range(10):
        event(client, api_key, username="target", success=False, event_id=f"takeover-{index}")
    assert event(client, api_key, username="target", success=True, event_id="takeover-success").status_code == 201
    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_then_success").one()
        assert alert.severity == "critical"
        assert "target" in alert.description


def test_nine_recent_failures_followed_by_success_do_not_raise_takeover(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "No takeover threshold site")
    for index in range(9):
        event(client, api_key, username="target", success=False, event_id=f"below-takeover-{index}")
    event(client, api_key, username="target", success=True, event_id="below-takeover-success")
    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_then_success").count() == 0


def test_takeover_detects_username_failures_from_multiple_ips(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Username takeover site")
    for index in range(10):
        response = event(client, api_key, username="target", ip_address=f"192.0.2.{index + 1}",
                         success=False, event_id=f"username-failure-{index}")
        assert response.status_code == 201
    assert event(client, api_key, username="target", ip_address="198.51.100.1",
                 success=True, event_id="username-success").status_code == 201
    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_then_success").one()
        assert alert.severity == "critical"
        assert alert.risk_score >= 90
        assert "10" in alert.description and "target" in alert.description


def test_failures_outside_ten_minute_window_do_not_raise_takeover(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Expired takeover site")
    for index in range(10):
        response = event(client, api_key, username="target", success=False,
                         timestamp=f"2025-01-02T09:{30 + index:02d}:00Z",
                         event_id=f"expired-failure-{index}")
        assert response.status_code == 201
    assert event(client, api_key, username="target", success=True,
                 timestamp="2025-01-02T10:05:00Z", event_id="expired-success").status_code == 201
    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_then_success").count() == 0


def test_other_company_failures_do_not_trigger_takeover(app):
    first, second = app.test_client(), app.test_client()
    register(first, "Takeover first", "takeoverfirst", "takeoverfirst@example.com")
    register(second, "Takeover second", "takeoversecond", "takeoversecond@example.com")
    login(first, "takeoverfirst")
    login(second, "takeoversecond")
    _, first_key = integrate(first, "Takeover first site")
    _, second_key = integrate(second, "Takeover second site")
    for index in range(9):
        event(first, first_key, username="target", success=False,
              event_id=f"tenant-failure-{index}")
    event(second, second_key, username="target", success=False, event_id="other-tenant-failure")
    assert event(first, first_key, username="target", success=True,
                 event_id="tenant-success").status_code == 201
    with app.app_context():
        first_org = Organization.query.filter_by(name="Takeover first").one()
        second_org = Organization.query.filter_by(name="Takeover second").one()
        assert Alert.query.filter_by(organization_id=first_org.id, rule_key="failed_then_success").count() == 0
        assert Alert.query.filter_by(organization_id=second_org.id, rule_key="failed_then_success").count() == 0


def test_events_from_different_companies_do_not_share_threshold(app):
    first, second = app.test_client(), app.test_client()
    register(first, "First company", "firstadmin", "first@example.com")
    register(second, "Second company", "secondadmin", "second@example.com")
    login(first, "firstadmin")
    login(second, "secondadmin")
    _, first_key = integrate(first, "First company site")
    _, second_key = integrate(second, "Second company site")

    for index in range(9):
        assert event(first, first_key, success=False, event_id=f"first-{index}").status_code == 201
    assert event(second, second_key, success=False, event_id="second-0").status_code == 201

    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_early_warning", status="open").count() == 1

    assert event(first, first_key, success=False, event_id="first-9").status_code == 201
    with app.app_context():
        first_org = Organization.query.filter_by(name="First company").one()
        second_org = Organization.query.filter_by(name="Second company").one()
        first_alerts = Alert.query.filter_by(organization_id=first_org.id).all()
        second_alerts = Alert.query.filter_by(organization_id=second_org.id).all()
        first_rule_alerts = [alert for alert in first_alerts if alert.rule_key != "ml_random_forest" and alert.status == "open"]
        assert len(first_rule_alerts) == 2
        assert {alert.event_count for alert in first_rule_alerts} == {10}
        assert [alert for alert in second_alerts if alert.rule_key != "ml_random_forest" and alert.status == "open"] == []


def test_events_from_different_apps_in_one_company_do_not_share_threshold(client, app):
    register(client)
    login(client)
    _, first_key = integrate(client, "First app")
    _, second_key = integrate(client, "Second app")

    for index in range(9):
        assert event(client, first_key, success=False, event_id=f"first-{index}").status_code == 201
    assert event(client, second_key, success=False, event_id="second-0").status_code == 201

    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_early_warning", status="open").count() == 1

    assert event(client, first_key, success=False, event_id="first-9").status_code == 201
    with app.app_context():
        first_app = Application.query.filter_by(name="First app").one()
        second_app = Application.query.filter_by(name="Second app").one()
        first_alerts = Alert.query.filter_by(application_id=first_app.id).all()
        second_alerts = Alert.query.filter_by(application_id=second_app.id).all()
        first_rule_alerts = [alert for alert in first_alerts if alert.rule_key != "ml_random_forest" and alert.status == "open"]
        assert len(first_rule_alerts) == 2
        assert {alert.event_count for alert in first_rule_alerts} == {10}
        assert [alert for alert in second_alerts if alert.rule_key != "ml_random_forest" and alert.status == "open"] == []


def test_many_usernames_from_same_ip_trigger_the_user_spray_rule(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "User spray site")

    for index in range(10):
        response = event(
            client, api_key, success=False, username=f"target-{index % 5}",
            event_id=f"spray-{index}",
        )
        assert response.status_code == 201

    with app.app_context():
        rule_keys = {alert.rule_key for alert in Alert.query.filter(Alert.rule_key != "ml_random_forest", Alert.status == "open").all()}
        assert rule_keys == {"failed_login_burst", "failed_login_user_spray"}
        spray_alert = Alert.query.filter_by(rule_key="failed_login_user_spray").one()
        assert spray_alert.event_count == 10


def test_duplicate_event_id_does_not_create_a_second_event_or_alert(client, app):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")

    for index in range(9):
        assert event(client, api_key, success=False, event_id=f"failed-{index}").status_code == 201

    payload = {
        "username": "example-user",
        "success": False,
        "ip_address": "192.0.2.1",
        "timestamp": "2025-01-02T10:05:00Z",
        "event_id": "threshold-event",
    }
    first = event(client, api_key, **payload)
    duplicate = event(client, api_key, **payload)
    assert first.status_code == 201
    assert duplicate.status_code == 200
    assert duplicate.json["status"] == "duplicate"

    with app.app_context():
        assert LoginEvent.query.count() == 10
        assert Alert.query.filter(Alert.rule_key != "ml_random_forest", Alert.status == "open").count() == 2
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().event_count == 10


def test_invalid_event_does_not_call_brute_force_detection(client, monkeypatch):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")
    calls = []

    def record_detection_call(login_event):
        calls.append(login_event)

    monkeypatch.setattr("app.dashboard.routes.detect_brute_force", record_detection_call)
    response = event(client, api_key, success=False, ip_address="not-an-ip")

    assert response.status_code == 400
    assert calls == []


def test_commit_error_rolls_back_event_and_alert_together(client, app, monkeypatch):
    register(client)
    login(client)
    _, api_key = integrate(client, "Brute force site")
    for index in range(9):
        assert event(client, api_key, success=False, event_id=f"failed-{index}").status_code == 201

    def fail_marked_commit(session):
        if session.info.pop("fail_brute_force_commit", False):
            raise SQLAlchemyError("controlled commit failure")

    sqlalchemy_event.listen(Session, "before_commit", fail_marked_commit)
    try:
        from app.dashboard import routes

        detector = routes.detect_brute_force

        def detect_then_mark_commit_error(login_event):
            alert = detector(login_event)
            if alert is not None:
                db.session().info["fail_brute_force_commit"] = True
            return alert

        monkeypatch.setattr(routes, "detect_brute_force", detect_then_mark_commit_error)
        failed_commit = event(client, api_key, success=False, event_id="failed-9")
    finally:
        sqlalchemy_event.remove(Session, "before_commit", fail_marked_commit)

    assert failed_commit.status_code == 500
    with app.app_context():
        assert LoginEvent.query.count() == 9
        assert Alert.query.filter_by(rule_key="failed_login_early_warning", status="open").count() == 1
