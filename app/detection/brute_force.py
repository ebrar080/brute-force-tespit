"""Rule based brute-force detection for recorded login events."""
from datetime import timedelta, timezone

from sqlalchemy import func

from app import db
from app.detection.risk import hybrid_risk_score, severity_for_score
from app.models import Alert, Application, LoginEvent


# Thresholds are deliberately centralized for clear operational review.
RULES = {
    "failed_login_burst": {
        "title": "Olası brute force saldırısı", "window_seconds": 60,
        "failed_login_threshold": 10, "distinct_username_threshold": 1,
        "description": "Aynı IP adresinden kısa sürede başarısız giriş yoğunluğu.",
    },
    "failed_login_user_spray": {
        "title": "Birden fazla kullanıcıya parola denemesi", "window_seconds": 60,
        "failed_login_threshold": 10, "distinct_username_threshold": 5,
        "description": "Aynı IP adresi farklı kullanıcı adlarını hedef aldı.",
    },
    "failed_login_username_burst": {
        "title": "Aynı kullanıcıya yoğun parola denemesi", "window_seconds": 60,
        "failed_login_threshold": 10, "distinct_username_threshold": 1,
        "description": "Aynı kullanıcı adı kısa sürede yoğun başarısız giriş aldı.",
    },
}
RULE_KEY = "failed_login_burst"
FAILURE_THRESHOLD = RULES[RULE_KEY]["failed_login_threshold"]
WINDOW_SECONDS = RULES[RULE_KEY]["window_seconds"]


def _utc_naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def _upsert_open_alert(application, login_event, rule_key, rule, event_count,
                       distinct_usernames, first_event_at, last_event_at, window_start):
    username_group = rule_key == "failed_login_username_burst"
    group_ip = None if username_group else login_event.ip_address
    group_username = login_event.username if username_group else None
    alert_query = Alert.query.filter_by(
        organization_id=application.organization_id,
        application_id=application.id,
        rule_key=rule_key,
        source_ip=group_ip,
        status="open",
    )
    if username_group:
        alert_query = alert_query.filter(Alert.username == group_username)
    alert = alert_query.filter(Alert.last_event_at >= window_start).order_by(
        Alert.created_at.desc(), Alert.id.desc()
    ).first()

    if rule_key == "failed_login_burst":
        description = f"Aynı IP adresinden son {rule['window_seconds']} saniyede {event_count} başarısız giriş tespit edildi."
    elif rule_key == "failed_login_user_spray":
        description = (f"Aynı IP adresinden son {rule['window_seconds']} saniyede {event_count} başarısız giriş "
                       f"ve {distinct_usernames} farklı kullanıcı adı tespit edildi.")
    else:
        source_count = db.session.query(func.count(func.distinct(LoginEvent.ip_address))).filter(
            LoginEvent.application_id == application.id,
            LoginEvent.username == login_event.username,
            LoginEvent.success.is_(False),
            LoginEvent.timestamp >= window_start,
            LoginEvent.timestamp <= last_event_at,
        ).scalar() or 0
        description = (f"Aynı kullanıcı adına son {rule['window_seconds']} saniyede {event_count} başarısız giriş, "
                       f"{source_count} farklı IP adresinden geldi.")

    score = hybrid_risk_score(rule_key, event_count, distinct_usernames)
    if alert is None:
        alert = Alert(
            organization_id=application.organization_id,
            application_id=application.id,
            rule_key=rule_key,
            title=rule["title"], description=description,
            severity=severity_for_score(score), status="open",
            source_ip=group_ip, username=login_event.username,
            first_event_at=first_event_at, last_event_at=last_event_at,
            event_count=event_count, risk_score=score,
        )
        db.session.add(alert)
    else:
        alert.last_event_at = max(alert.last_event_at, last_event_at)
        alert.event_count = event_count
        alert.username = login_event.username
        alert.description = description
        alert.risk_score = score
        alert.severity = severity_for_score(score)
    return alert


def detect_brute_force(login_event, threshold=FAILURE_THRESHOLD, window_seconds=WINDOW_SECONDS):
    """Create or update company/application scoped alerts for failed login windows."""
    if login_event.success:
        return None
    event_timestamp = _utc_naive(login_event.timestamp)
    db.session.flush()
    application = db.session.get(Application, login_event.application_id)
    if application is None:
        return None

    def summarize(start):
        return db.session.query(
            func.count(LoginEvent.id), func.count(func.distinct(LoginEvent.username)),
            func.min(LoginEvent.timestamp), func.max(LoginEvent.timestamp),
        ).filter(
            LoginEvent.application_id == application.id,
            LoginEvent.ip_address == login_event.ip_address,
            LoginEvent.success.is_(False),
            LoginEvent.timestamp >= start,
            LoginEvent.timestamp <= event_timestamp,
        ).one()

    created = []
    start = event_timestamp - timedelta(seconds=window_seconds)
    count, users, first, last = summarize(start)
    rule = RULES[RULE_KEY]
    if count >= threshold:
        created.append(_upsert_open_alert(application, login_event, RULE_KEY, rule, count, users, first, last, start))

    spray_key = "failed_login_user_spray"
    spray = RULES[spray_key]
    spray_start = event_timestamp - timedelta(seconds=spray["window_seconds"])
    spray_count, spray_users, spray_first, spray_last = summarize(spray_start)
    if spray_count >= spray["failed_login_threshold"] and spray_users >= spray["distinct_username_threshold"]:
        created.append(_upsert_open_alert(application, login_event, spray_key, spray, spray_count,
                                          spray_users, spray_first, spray_last, spray_start))

    user_key = "failed_login_username_burst"
    user_rule = RULES[user_key]
    user_start = event_timestamp - timedelta(seconds=user_rule["window_seconds"])
    user_count, distinct, user_first, user_last = db.session.query(
        func.count(LoginEvent.id), func.count(func.distinct(LoginEvent.username)),
        func.min(LoginEvent.timestamp), func.max(LoginEvent.timestamp),
    ).filter(
        LoginEvent.application_id == application.id,
        LoginEvent.username == login_event.username,
        LoginEvent.success.is_(False),
        LoginEvent.timestamp >= user_start,
        LoginEvent.timestamp <= event_timestamp,
    ).one()
    if user_count >= user_rule["failed_login_threshold"]:
        created.append(_upsert_open_alert(application, login_event, user_key, user_rule, user_count,
                                          distinct, user_first, user_last, user_start))

    # Ingestion updates the application row first, serializing SQLite writers.
    return created[0] if created else None
