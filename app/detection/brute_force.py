"""Rule based brute-force detection for recorded login events."""
from datetime import timedelta, timezone

from sqlalchemy import func

from app import db
from app.detection.risk import hybrid_risk_score, severity_for_score
from app.detection.bad_ips import is_known_bad_ip
from app.models import Alert, Application, LoginEvent, ManagedIP, OrganizationRuleSetting


# Thresholds are deliberately centralized for clear operational review.
RULES = {
    "failed_login_early_warning": {"title": "Erken uyarı: şüpheli başarısız giriş artışı", "window_seconds": 60, "failed_login_threshold": 5, "distinct_username_threshold": 1, "description": "Düşük önem düzeyinde erken uyarı."},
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
    "failed_login_flood": {"title": "Kritik: yoğun otomatik saldırı", "window_seconds": 60, "failed_login_threshold": 25, "distinct_username_threshold": 1, "description": "Otomatik saldırı yoğunluğu."},
    "failed_login_slow_15m": {"title": "Yavaş parola denemesi (15 dakika)", "window_seconds": 900, "failed_login_threshold": 25, "distinct_username_threshold": 1, "description": "Uzun pencerede başarısız giriş yoğunluğu."},
    "failed_login_slow_1h": {"title": "Yavaş parola denemesi (1 saat)", "window_seconds": 3600, "failed_login_threshold": 40, "distinct_username_threshold": 1, "description": "Saatlik başarısız giriş yoğunluğu."},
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
    trusted_ip = ManagedIP.query.filter_by(organization_id=application.organization_id,
        ip_address=login_event.ip_address, trusted=True, is_active=True).first() is not None
    if trusted_ip:
        description += " Güvenilir IP."
        score = max(0, score - 20)
    if rule_key == "failed_login_early_warning":
        score = min(score, 59)
    if rule_key == "failed_login_flood":
        score = max(score, 80)
    known_bad = is_known_bad_ip(login_event.ip_address)
    if known_bad:
        description += " Bilinen kötü IP listesinde."
        score = min(100, score + 10)
    if rule_key == "failed_login_early_warning":
        score = min(score, 59)
    severity = severity_for_score(score)
    if trusted_ip:
        severity = {"critical": "high", "high": "medium", "medium": "low", "low": "low"}[severity]
    if alert is None:
        alert = Alert(
            organization_id=application.organization_id,
            application_id=application.id,
            rule_key=rule_key,
            title=rule["title"], description=description,
            severity=severity, status="open",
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
        alert.severity = severity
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
    settings = {item.rule_key: item for item in OrganizationRuleSetting.query.filter_by(
        organization_id=application.organization_id).all()}
    burst_setting = settings.get(RULE_KEY)
    effective_window = burst_setting.window_seconds if burst_setting else window_seconds
    effective_threshold = burst_setting.failed_login_threshold if burst_setting else threshold
    if burst_setting and not burst_setting.enabled:
        effective_threshold = 10**9
    start = event_timestamp - timedelta(seconds=effective_window)
    count, users, first, last = summarize(start)
    rule = dict(RULES[RULE_KEY], window_seconds=effective_window)
    if count >= effective_threshold:
        created.append(_upsert_open_alert(application, login_event, RULE_KEY, rule, count, users, first, last, start))

    # Evaluate configurable same-IP rules from one summary per distinct window.
    for key in ("failed_login_early_warning", "failed_login_flood", "failed_login_slow_15m", "failed_login_slow_1h"):
        configured = settings.get(key)
        if configured and not configured.enabled:
            continue
        item = RULES[key]
        seconds = configured.window_seconds if configured else item["window_seconds"]
        minimum = configured.failed_login_threshold if configured else item["failed_login_threshold"]
        rule_start = event_timestamp - timedelta(seconds=seconds)
        rule_count, rule_users, rule_first, rule_last = summarize(rule_start)
        if rule_count >= minimum:
            created.append(_upsert_open_alert(application, login_event, key, item, rule_count,
                rule_users, rule_first, rule_last, rule_start))

    spray_key = "failed_login_user_spray"
    spray_setting = settings.get(spray_key)
    spray = dict(RULES[spray_key], window_seconds=spray_setting.window_seconds if spray_setting else RULES[spray_key]["window_seconds"],
        failed_login_threshold=spray_setting.failed_login_threshold if spray_setting else RULES[spray_key]["failed_login_threshold"])
    if spray_setting and not spray_setting.enabled:
        spray["failed_login_threshold"] = 10**9
    spray_start = event_timestamp - timedelta(seconds=spray["window_seconds"])
    spray_count, spray_users, spray_first, spray_last = summarize(spray_start)
    if spray_count >= spray["failed_login_threshold"] and spray_users >= spray["distinct_username_threshold"]:
        created.append(_upsert_open_alert(application, login_event, spray_key, spray, spray_count,
                                          spray_users, spray_first, spray_last, spray_start))

    user_key = "failed_login_username_burst"
    user_setting = settings.get(user_key)
    user_rule = dict(RULES[user_key], window_seconds=user_setting.window_seconds if user_setting else RULES[user_key]["window_seconds"],
        failed_login_threshold=user_setting.failed_login_threshold if user_setting else RULES[user_key]["failed_login_threshold"])
    if user_setting and not user_setting.enabled:
        user_rule["failed_login_threshold"] = 10**9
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

    # Fold same-IP tier alerts into the strongest currently-open tier.
    tiers = {"failed_login_early_warning": 1, "failed_login_burst": 2, "failed_login_flood": 3}
    tier_window_start = event_timestamp - timedelta(seconds=60)
    tier_alerts = Alert.query.filter(Alert.organization_id == application.organization_id,
        Alert.application_id == application.id, Alert.source_ip == login_event.ip_address,
        Alert.status == "open", Alert.rule_key.in_(tiers),
        Alert.last_event_at >= tier_window_start,
        Alert.last_event_at <= event_timestamp).all()
    if len(tier_alerts) > 1:
        strongest = max(tier_alerts, key=lambda alert: tiers[alert.rule_key])
        for weaker in tier_alerts:
            if weaker.id != strongest.id:
                weaker.status = "resolved"
                weaker.description += " Üst seviyeye yükseltildi."
    # Ingestion updates the application row first, serializing SQLite writers.
    return created[0] if created else None


def detect_account_takeover(login_event):
    """Raise a critical alert when recent failures are followed by success."""
    if not login_event.success:
        return None
    db.session.flush()
    application = db.session.get(Application, login_event.application_id)
    if application is None:
        return None
    timestamp = _utc_naive(login_event.timestamp)
    start = timestamp - timedelta(minutes=10)
    base = LoginEvent.query.filter(LoginEvent.application_id == application.id,
        LoginEvent.success.is_(False), LoginEvent.timestamp >= start,
        LoginEvent.timestamp <= timestamp)
    ip_count = base.filter(LoginEvent.ip_address == login_event.ip_address).count()
    user_count = base.filter(LoginEvent.username == login_event.username).count()
    count = max(ip_count, user_count)
    if count < 10:
        return None
    rule = {"title": "Olası hesap ele geçirme", "window_seconds": 600}
    alert = _upsert_open_alert(application, login_event, "failed_then_success", rule,
        count, 1, start, timestamp, start)
    alert.severity = "critical"
    alert.risk_score = 100 if is_known_bad_ip(login_event.ip_address) else 90
    alert.description = f"{count} başarısız denemeden sonra {login_event.username} kullanıcısı için başarılı giriş oldu."
    return alert
