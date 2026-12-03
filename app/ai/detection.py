"""Optional Random Forest signals and bounded hybrid alert scoring."""
from datetime import timedelta, timezone

from sqlalchemy import func, or_

from app import db
from app.ai.features import features_for_login_event
from app.ai.predict import predict_event
from app.detection.risk import hybrid_risk_score, severity_for_score
from app.models import Alert, Application, LoginEvent


ML_RULE_KEY = "ml_random_forest"
ML_WINDOW_SECONDS = 60
ML_ALERT_THRESHOLD = 0.65


def detect_ml_brute_force(login_event):
    """Add model evidence when available; missing models never interrupt ingestion."""
    if login_event.success:
        return None
    features = features_for_login_event(db.session, login_event, ML_WINDOW_SECONDS)
    prediction = predict_event(features)
    if prediction is None:
        return None
    application = db.session.get(Application, login_event.application_id)
    if application is None:
        return None
    timestamp = login_event.timestamp
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    start = timestamp - timedelta(seconds=ML_WINDOW_SECONDS)

    # Correlate ML evidence with rule alerts in this company/application/window.
    correlated = Alert.query.filter(
        Alert.organization_id == application.organization_id,
        Alert.application_id == application.id,
        Alert.status == "open",
        Alert.rule_key != ML_RULE_KEY,
        Alert.last_event_at >= start,
        or_(Alert.source_ip == login_event.ip_address,
            (Alert.rule_key == "failed_login_username_burst") & (Alert.username == login_event.username)),
    ).all()
    for alert in correlated:
        score = hybrid_risk_score(
            alert.rule_key, alert.event_count,
            features["unique_username_count"],
            prediction["class"], prediction["probability"],
        )
        alert.risk_score = score
        alert.ml_probability = prediction["probability"]
        alert.severity = severity_for_score(score)

    if prediction["class"] != "brute_force" or prediction["probability"] < ML_ALERT_THRESHOLD:
        return None

    first = db.session.query(func.min(LoginEvent.timestamp)).filter(
        LoginEvent.application_id == application.id,
        LoginEvent.ip_address == login_event.ip_address,
        LoginEvent.timestamp >= start,
        LoginEvent.timestamp <= timestamp,
    ).scalar() or timestamp
    alert = Alert.query.filter_by(
        organization_id=application.organization_id,
        application_id=application.id,
        rule_key=ML_RULE_KEY,
        source_ip=login_event.ip_address,
        status="open",
    ).filter(Alert.last_event_at >= start).order_by(
        Alert.created_at.desc(), Alert.id.desc()
    ).first()
    score = hybrid_risk_score(
        ML_RULE_KEY, features["failed_login_count"],
        features["unique_username_count"],
        prediction["class"], prediction["probability"],
    )
    description = (
        "Random Forest, son 60 saniyedeki olay özelliklerini brute-force olarak sınıflandırdı. "
        "Olasılık ayrı kanıt alanında gösterilir; risk puanı değildir. Otomatik IP engellemesi yapılmaz."
    )
    if alert is None:
        alert = Alert(
            organization_id=application.organization_id,
            application_id=application.id,
            rule_key=ML_RULE_KEY,
            title="ML destekli brute force şüphesi",
            description=description,
            severity=severity_for_score(score), status="open",
            source_ip=login_event.ip_address, username=login_event.username,
            first_event_at=first, last_event_at=timestamp,
            event_count=features["failed_login_count"], risk_score=score,
            ml_probability=prediction["probability"],
        )
        db.session.add(alert)
    else:
        alert.last_event_at = max(alert.last_event_at, timestamp)
        alert.event_count = features["failed_login_count"]
        alert.username = login_event.username
        alert.description = description
        alert.risk_score = score
        alert.ml_probability = prediction["probability"]
        alert.severity = severity_for_score(score)
    return alert
