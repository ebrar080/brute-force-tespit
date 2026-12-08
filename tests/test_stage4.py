from app.detection.bad_ips import is_known_bad_ip
from app.models import NotificationChannel, OrganizationRuleSetting
from scripts.threshold_analysis import COLUMNS, analyze_thresholds
from test_enterprise import login, register


def test_organization_rule_settings_are_company_scoped(client, app):
    other = app.test_client()
    register(client, "Rule company one", "rulesone", "rules1@example.com")
    register(other, "Rule company two", "rulestwo", "rules2@example.com")
    login(client, "rulesone")
    login(other, "rulestwo")
    response = client.post("/api/rules/failed_login_burst", json={
        "failed_login_threshold": 17, "window_seconds": 180, "enabled": True,
    })
    assert response.status_code == 200
    with app.app_context():
        settings = OrganizationRuleSetting.query.all()
        assert len(settings) == 1
        assert settings[0].failed_login_threshold == 17
        assert settings[0].organization_id != 0
    assert b'value="17"' in client.get("/rules").data
    assert b'value="10"' in other.get("/rules").data


def test_bad_ip_list_supports_cidr_and_skips_broken_files(tmp_path, monkeypatch):
    path = tmp_path / "bad-ips.txt"
    path.write_text("203.0.113.0/24\n# comment\n", encoding="utf-8")
    monkeypatch.setenv("AUTHSHIELD_BAD_IP_LIST", str(path))
    assert is_known_bad_ip("203.0.113.12")
    assert not is_known_bad_ip("198.51.100.12")
    path.write_text("not-a-network\n", encoding="utf-8")
    from app.detection.bad_ips import _load
    _load.cache_clear()
    assert not is_known_bad_ip("203.0.113.12")


def test_threshold_analysis_emits_expected_columns_for_small_sample():
    rows = analyze_thresholds(samples_per_class=12, seed=31)
    assert len(rows) == 7
    assert tuple(rows[0]) == COLUMNS


def test_notification_channels_do_not_cross_company_and_secret_is_one_time(client, app, monkeypatch):
    other = app.test_client()
    register(client, "Notification company one", "notifyone", "notify1@example.com")
    register(other, "Notification company two", "notifytwo", "notify2@example.com")
    login(client, "notifyone")
    login(other, "notifytwo")
    monkeypatch.setattr("app.notifications.validate_webhook_target", lambda target: target)
    created = client.post("/api/notification-channels", json={
        "type": "webhook", "target": "https://hook.example.test", "min_severity": "high",
    })
    assert created.status_code == 201
    secret = created.json["secret"]
    assert secret
    assert secret not in client.get("/api/notification-channels").get_data(as_text=True)
    assert other.get("/api/notification-channels").json["channels"] == []
    with app.app_context():
        channel = NotificationChannel.query.one()
        assert channel.secret_encrypted != secret

