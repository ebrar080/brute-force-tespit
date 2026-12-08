import hashlib
import ipaddress
import csv
import io
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from werkzeug.exceptions import RequestEntityTooLarge

from flask import Blueprint, abort, current_app, flash, jsonify, make_response, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import csrf, db
from app.ai.detection import detect_ml_brute_force
from app.ai.explain import FEATURE_LABELS, cic_ids2017_status, global_shap_summary
from app.ai.evaluate import evaluate_model
from app.ai.features import FEATURE_NAMES, features_for_login_event
from app.ai.predict import model_artifact_is_outdated, model_is_available, model_metadata, predict_event
from app.auth.forms import IntegrationForm, ProfileSettingsForm
from app.detection.brute_force import RULES, detect_account_takeover, detect_brute_force
from app.dashboard.utils import format_tr, to_tr
from app.models import Alert, Application, LoginEvent, ManagedIP, OrganizationRuleSetting, NotificationChannel
from app.models import User
from app.security import consume_limit, organization_admin_required


dashboard_bp = Blueprint("dashboard", __name__, url_prefix="")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")
EVENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_api_key(api_key):
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def organization_applications():
    return Application.query.filter_by(organization_id=current_user.organization_id)


def dashboard_stats():
    app_ids = organization_applications().with_entities(Application.id).statement
    event_filter = LoginEvent.application_id.in_(app_ids)
    events = LoginEvent.query.filter(event_filter)
    total, successful, failed, unique_ips = events.with_entities(
        func.count(LoginEvent.id),
        func.count().filter(LoginEvent.success.is_(True)),
        func.count().filter(LoginEvent.success.is_(False)),
        func.count(func.distinct(LoginEvent.ip_address)),
    ).one()
    connected = organization_applications().filter(
        Application.is_active.is_(True), Application.last_event_at.isnot(None)
    ).count()

    hour = utc_now().replace(minute=0, second=0, microsecond=0)
    hours = [hour - timedelta(hours=offset) for offset in range(23, -1, -1)]
    hour_format = "%Y-%m-%d %H"
    bucket = func.strftime(hour_format, LoginEvent.timestamp)
    rows = events.filter(
        LoginEvent.timestamp >= hours[0], LoginEvent.timestamp < hour + timedelta(hours=1)
    ).with_entities(bucket, LoginEvent.success, func.count()).group_by(bucket, LoginEvent.success)
    counts = {(key, success): count for key, success, count in rows}
    success_series = [counts.get((start.strftime(hour_format), True), 0) for start in hours]
    failed_series = [counts.get((start.strftime(hour_format), False), 0) for start in hours]
    return {
        "total": total, "successful": successful, "failed": failed,
        "failure_rate": round(failed / total * 100, 1) if total else 0.0,
        "unique_ips": unique_ips, "connected_apps": connected,
        "labels": [to_tr(start).strftime("%H:%M") + " TRT" for start in hours],
        "success_series": success_series,
        "failed_series": failed_series,
        "has_chart_data": any(success_series) or any(failed_series),
        "has_success_data": any(success_series),
        "has_failed_data": any(failed_series),
        "recent": events.order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).limit(10).all(),
        "database_status": "Çevrimiçi",
        "ingestion_status": "Olay alındı" if connected else "Bağlantı bekleniyor",
    }


def public_api_endpoint():
    path = url_for("dashboard.receive_login_event")
    base = current_app.config["AUTHSHIELD_PUBLIC_API_URL"]
    if not base:
        return "http://127.0.0.1:5000" + path
    return base if base.endswith(path) else base + path


def integration_activity():
    return organization_applications().outerjoin(LoginEvent).add_columns(
        func.count(LoginEvent.id), func.max(LoginEvent.received_at)
    ).group_by(Application.id)


def connection_status(application, event_count, last_received, now):
    if not application.is_active:
        label, badge = "Entegrasyon devre dışı", "danger"
    elif not event_count:
        label, badge = "Bağlantı bekleniyor", "badge-warning"
    elif now - last_received >= timedelta(hours=24):
        label, badge = "Uzun süredir veri alınmadı", "badge-warning"
    else:
        label, badge = "Veri alınıyor", "success"

    return {
        "label": label,
        "badge": badge,
        "event_count": event_count,
        "last_received": format_tr(last_received),
    }


def render_integrations(form, created_key=None, key_application_id=None):
    now = utc_now()
    applications = [
        (application, connection_status(application, count, last_received, now))
        for application, count, last_received in integration_activity().order_by(
            Application.created_at.desc(), Application.id.desc()
        )
    ]
    response = make_response(render_template(
        "dashboard/integrations.html", form=form, applications=applications, created_key=created_key,
        key_application_id=key_application_id, api_endpoint=public_api_endpoint(),
    ))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@dashboard_bp.get("/api/integrations/<int:application_id>/status")
@organization_admin_required
def integration_status(application_id):
    application, count, last_received = integration_activity().filter(
        Application.id == application_id
    ).first_or_404()
    response = jsonify(connection_status(application, count, last_received, utc_now()))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.route("/")
@organization_admin_required
def overview():
    return render_template("dashboard/overview.html", stats=dashboard_stats())


@dashboard_bp.route("/events")
@organization_admin_required
def live_events():
    return render_template("dashboard/events.html")


def organization_alerts_query():
    return Alert.query.join(Application, Alert.application_id == Application.id).filter(
        Alert.organization_id == current_user.organization_id,
        Application.organization_id == current_user.organization_id,
    )


@dashboard_bp.get("/alerts")
@organization_admin_required
def alerts():
    page = max(request.args.get("page", 1, type=int), 1)
    pagination = organization_alerts_query().order_by(
        Alert.created_at.desc(), Alert.id.desc()
    ).paginate(page=page, per_page=25, error_out=False)
    response = make_response(render_template(
        "dashboard/alerts.html", pagination=pagination,
        model_available=model_is_available(),
    ))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.patch("/api/alerts/<int:alert_id>/status")
@organization_admin_required
def update_alert_status(alert_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("status") not in ("open", "investigating", "resolved"):
        return jsonify(error="Geçerli durum değerleri: open, investigating, resolved."), 400

    alert = organization_alerts_query().filter(Alert.id == alert_id).first()
    if alert is None:
        return jsonify(error="Alarm bulunamadı."), 404

    alert.status = data["status"]
    alert.updated_at = utc_now()
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="Alarm durumu kaydedilemedi."), 503

    response = jsonify(id=alert.id, status=alert.status)
    response.headers["Cache-Control"] = "no-store"
    return response


def _report_period():
    today = utc_now().date()
    try:
        end = datetime.strptime(request.args.get("to", today.isoformat()), "%Y-%m-%d").date()
        start = datetime.strptime(request.args.get("from", (today - timedelta(days=6)).isoformat()), "%Y-%m-%d").date()
    except ValueError:
        abort(400)
    if start > end or (end - start).days > 89:
        abort(400)
    return start, end


def _report_query(start, end):
    return LoginEvent.query.join(Application).filter(
        Application.organization_id == current_user.organization_id,
        LoginEvent.timestamp >= datetime.combine(start, datetime.min.time()),
        LoginEvent.timestamp < datetime.combine(end + timedelta(days=1), datetime.min.time()),
    )


@dashboard_bp.get("/reports")
@organization_admin_required
def reports():
    start, end = _report_period()
    query = _report_query(start, end)
    total, successful, failed, unique_ips = query.with_entities(
        func.count(LoginEvent.id),
        func.count().filter(LoginEvent.success.is_(True)),
        func.count().filter(LoginEvent.success.is_(False)),
        func.count(func.distinct(LoginEvent.ip_address)),
    ).one()
    top_ips = query.filter(LoginEvent.success.is_(False)).with_entities(
        LoginEvent.ip_address, func.count(LoginEvent.id)
    ).group_by(LoginEvent.ip_address).order_by(func.count(LoginEvent.id).desc()).limit(10).all()
    top_users = query.filter(LoginEvent.success.is_(False)).with_entities(
        LoginEvent.username, func.count(LoginEvent.id)
    ).group_by(LoginEvent.username).order_by(func.count(LoginEvent.id).desc()).limit(10).all()
    return render_template("dashboard/reports.html", start=start, end=end,
                           total=total, successful=successful, failed=failed,
                           unique_ips=unique_ips, top_ips=top_ips, top_users=top_users)


@dashboard_bp.get("/reports/export.csv")
@organization_admin_required
def export_report():
    start, end = _report_period()
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["timestamp_utc", "application", "username", "ip_address", "result", "event_id"])
    def safe_cell(value):
        value = value or ""
        suspicious = isinstance(value, str) and value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@"))
        return "'" + value if suspicious else value
    rows = _report_query(start, end).order_by(LoginEvent.timestamp.asc(), LoginEvent.id.asc()).limit(50000)
    for event in rows:
        writer.writerow([event.timestamp.isoformat() + "Z", safe_cell(event.application.name),
                         safe_cell(event.username), event.ip_address,
                         "success" if event.success else "failed", safe_cell(event.event_id)])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=authshield-report-{start}-{end}.csv"
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.get("/ip-management")
@organization_admin_required
def ip_management():
    entries = ManagedIP.query.filter_by(organization_id=current_user.organization_id).order_by(
        ManagedIP.is_active.desc(), ManagedIP.created_at.desc(), ManagedIP.id.desc()
    ).all()
    return render_template("dashboard/ip_management.html", entries=entries)


@dashboard_bp.post("/api/ip-management")
@organization_admin_required
def add_managed_ip():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON nesnesi gereklidir."), 400
    try:
        if not isinstance(data.get("ip_address"), str) or "%" in data["ip_address"]:
            raise ValueError("Invalid scoped address")
        address = str(ipaddress.ip_address(data.get("ip_address", "")))
    except (TypeError, ValueError):
        return jsonify(error="Geçerli bir IP adresi girin."), 400
    action = data.get("action", "watch")
    reason = data.get("reason", "")
    if action not in ("watch", "blocklist", "trusted") or not isinstance(reason, str) or len(reason) > 500:
        return jsonify(error="Geçersiz işlem veya açıklama."), 400
    trusted = action == "trusted"
    if trusted:
        action = "watch"
    entry = ManagedIP.query.filter_by(organization_id=current_user.organization_id, ip_address=address).first()
    if entry is None:
        entry = ManagedIP(organization_id=current_user.organization_id, ip_address=address,
                          action=action, reason=reason.strip(), created_by=current_user.id, is_active=True, trusted=trusted)
        db.session.add(entry)
    else:
        entry.action, entry.reason, entry.is_active, entry.trusted = action, reason.strip(), True, trusted
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="IP kaydı kaydedilemedi."), 503
    return jsonify(id=entry.id, ip_address=entry.ip_address, action=entry.action, is_active=entry.is_active, trusted=entry.trusted), 201


@dashboard_bp.patch("/api/ip-management/<int:entry_id>")
@organization_admin_required
def update_managed_ip(entry_id):
    entry = ManagedIP.query.filter_by(id=entry_id, organization_id=current_user.organization_id).first_or_404()
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("is_active") not in (True, False):
        return jsonify(error="is_active boolean olmalıdır."), 400
    entry.is_active = data["is_active"]
    db.session.commit()
    return jsonify(id=entry.id, is_active=entry.is_active)


@dashboard_bp.get("/rules")
@organization_admin_required
def detection_rules():
    settings = {item.rule_key: item for item in OrganizationRuleSetting.query.filter_by(
        organization_id=current_user.organization_id).all()}
    from scripts.threshold_analysis import analyze_thresholds
    threshold_results = analyze_thresholds(samples_per_class=80)
    return render_template("dashboard/rules.html", rules=RULES, settings=settings,
        threshold_results=threshold_results)


@dashboard_bp.post("/api/rules/<rule_key>")
@organization_admin_required
def update_detection_rule(rule_key):
    if rule_key not in RULES:
        abort(404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON nesnesi gereklidir."), 400
    if data.get("reset") is True:
        OrganizationRuleSetting.query.filter_by(organization_id=current_user.organization_id,
            rule_key=rule_key).delete()
        db.session.commit()
        return jsonify(status="reset")
    threshold, window = data.get("failed_login_threshold"), data.get("window_seconds")
    enabled = data.get("enabled", True)
    if (isinstance(threshold, bool) or not isinstance(threshold, int) or not 3 <= threshold <= 1000
        or isinstance(window, bool) or not isinstance(window, int) or not 10 <= window <= 86400
        or not isinstance(enabled, bool)):
        return jsonify(error="Eşik, pencere veya etkinlik değeri geçersiz."), 400
    setting = OrganizationRuleSetting.query.filter_by(organization_id=current_user.organization_id,
        rule_key=rule_key).first()
    if setting is None:
        setting = OrganizationRuleSetting(organization_id=current_user.organization_id, rule_key=rule_key)
        db.session.add(setting)
    setting.failed_login_threshold, setting.window_seconds, setting.enabled = threshold, window, enabled
    db.session.commit()
    return jsonify(status="saved")


@dashboard_bp.get("/ai-model")
@organization_admin_required
def ai_model():
    available = model_is_available()
    model_outdated = model_artifact_is_outdated()
    evaluation = None
    evaluation_error = None
    global_explanation = {"available": False, "message": "Model mevcut değil.", "features": []}
    latest_prediction = None
    if available:
        try:
            evaluation = evaluate_model()
        except Exception:
            current_app.logger.exception("AI model evaluation failed")
            evaluation_error = "Model mevcut ancak değerlendirme şu anda tamamlanamadı."
        try:
            global_explanation = global_shap_summary()
            if not global_explanation.get("available"):
                current_app.logger.warning("Global SHAP summary unavailable: %s", global_explanation.get("message"))
            rows = global_explanation.get("features", [])
            max_value = max((row["mean_abs_shap"] for row in rows), default=0.0)
            for row in rows:
                row["bar_width"] = round(100 * row["mean_abs_shap"] / max_value, 1) if max_value else 0
        except Exception:
            current_app.logger.exception("Global SHAP summary failed")
            global_explanation = {
                "available": False,
                "message": "Genel SHAP açıklaması şu anda hesaplanamadı.",
                "features": [],
            }

        # Never cross the signed-in administrator's organization boundary.
        latest_event = LoginEvent.query.join(Application).filter(
            Application.organization_id == current_user.organization_id,
        ).order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).first()
        if latest_event is not None:
            try:
                latest_features = features_for_login_event(db.session, latest_event)
                prediction = predict_event(latest_features)
                if prediction is not None:
                    explanation = prediction.get("explanation", {})
                    contributions = explanation.get("contributions", [])
                    maximum = max((abs(item["shap_value"]) for item in contributions), default=0.0)
                    for item in contributions:
                        item["bar_width"] = round(100 * abs(item["shap_value"]) / maximum, 1) if maximum else 0
                    if not explanation.get("available"):
                        current_app.logger.warning("Single-event SHAP explanation unavailable: %s", explanation.get("message"))
                    latest_prediction = {
                        "timestamp": format_tr(latest_event.timestamp),
                        "class": prediction["class"],
                        "probability": prediction["probability"],
                        "features": latest_features,
                        "explanation": explanation,
                    }
                else:
                    latest_prediction = {
                        "timestamp": format_tr(latest_event.timestamp),
                        "error": "Model bu giriş olayı için tahmin üretemedi.",
                    }
            except Exception:
                current_app.logger.exception("Latest event prediction explanation failed")
                latest_prediction = {
                    "timestamp": format_tr(latest_event.timestamp),
                    "error": "Son giriş olayı için tahmin açıklaması hesaplanamadı.",
                }

    return render_template("dashboard/ai_model.html", model_available=available, model_outdated=model_outdated,
                           features=FEATURE_NAMES, feature_labels=FEATURE_LABELS,
                           evaluation=evaluation,
                           evaluation_error=evaluation_error,
                           model_metadata=model_metadata() if available else None,
                           global_explanation=global_explanation,
                           latest_prediction=latest_prediction,
                           cic_dataset=cic_ids2017_status())


@dashboard_bp.route("/settings", methods=["GET", "POST"])
@organization_admin_required
def settings():
    form = ProfileSettingsForm(obj=current_user)
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        duplicate = User.query.filter(func.lower(User.email) == email, User.id != current_user.id).first()
        if duplicate:
            form.email.errors.append("Bu e-posta adresi başka bir hesapta kullanılıyor.")
        else:
            current_user.full_name = form.full_name.data.strip()
            current_user.email = email
            try:
                db.session.commit()
                flash("Hesap bilgileri kaydedildi.", "success")
                return redirect(url_for("dashboard.settings"))
            except SQLAlchemyError:
                db.session.rollback()
                flash("Ayarlar kaydedilemedi. Lütfen tekrar deneyin.", "danger")

    try:
        db.session.execute(db.select(1)).scalar_one()
        database_status = "Çevrimiçi"
    except SQLAlchemyError:
        db.session.rollback()
        database_status = "Erişilemiyor"
    applications = organization_applications().all()
    active_count = sum(application.is_active for application in applications)
    connected_count = sum(application.is_active and application.last_event_at is not None for application in applications)
    demo_source = os.path.isfile(os.path.join(current_app.root_path, "..", "demo_app", "server.py"))
    response = make_response(render_template(
        "dashboard/settings.html", form=form, database_status=database_status,
        model_available=model_is_available(), application_count=len(applications),
        active_application_count=active_count, connected_application_count=connected_count,
        demo_source_available=demo_source,
        session_cookie_secure=current_app.config.get("SESSION_COOKIE_SECURE", False),
        csrf_enabled=current_app.config.get("WTF_CSRF_ENABLED", False),
        app_version=current_app.config.get("APP_VERSION") or "Sürüm etiketi yapılandırılmamış",
    ))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.get("/api/notification-channels")
@organization_admin_required
def list_notification_channels():
    channels = NotificationChannel.query.filter_by(organization_id=current_user.organization_id).order_by(NotificationChannel.id).all()
    return jsonify(channels=[{"id": item.id, "type": item.type, "target": item.target,
        "min_severity": item.min_severity, "enabled": item.enabled,
        "secret_masked": bool(item.secret_encrypted)} for item in channels],
        email_configured=all(os.getenv(name) for name in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM")))


@dashboard_bp.post("/api/notification-channels")
@organization_admin_required
def add_notification_channel():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON nesnesi gereklidir."), 400
    channel_type, target = data.get("type"), data.get("target")
    severity = data.get("min_severity", "medium")
    if channel_type not in ("webhook", "email") or not isinstance(target, str) or not 1 <= len(target) <= 1000 or severity not in ("low", "medium", "high", "critical"):
        return jsonify(error="Bildirim kanalı alanları geçersiz."), 400
    secret = None
    encrypted = None
    if channel_type == "webhook":
        from app.notifications import encrypt_secret, validate_webhook_target
        try:
            validate_webhook_target(target)
        except ValueError as error:
            return jsonify(error=str(error)), 400
        secret = secrets.token_urlsafe(32)
        encrypted = encrypt_secret(secret, current_app.config["SECRET_KEY"])
    elif "@" not in target:
        return jsonify(error="Geçerli bir e-posta adresi girin."), 400
    channel = NotificationChannel(organization_id=current_user.organization_id, type=channel_type,
        target=target, secret_encrypted=encrypted, min_severity=severity,
        enabled=(channel_type != "email" or all(os.getenv(name) for name in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM"))))
    db.session.add(channel)
    db.session.commit()
    return jsonify(id=channel.id, type=channel.type, target=channel.target,
        secret=secret, status="created" if channel.enabled else "email_not_configured"), 201


@dashboard_bp.patch("/api/notification-channels/<int:channel_id>")
@organization_admin_required
def update_notification_channel(channel_id):
    channel = NotificationChannel.query.filter_by(id=channel_id, organization_id=current_user.organization_id).first_or_404()
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("enabled") not in (True, False):
        return jsonify(error="enabled boolean olmalıdır."), 400
    channel.enabled = data["enabled"]
    db.session.commit()
    return jsonify(id=channel.id, enabled=channel.enabled)


@dashboard_bp.delete("/api/notification-channels/<int:channel_id>")
@organization_admin_required
def delete_notification_channel(channel_id):
    channel = NotificationChannel.query.filter_by(id=channel_id, organization_id=current_user.organization_id).first_or_404()
    db.session.delete(channel)
    db.session.commit()
    return jsonify(status="deleted")


@dashboard_bp.post("/api/notification-channels/<int:channel_id>/test")
@organization_admin_required
def test_notification_channel(channel_id):
    channel = NotificationChannel.query.filter_by(id=channel_id,
        organization_id=current_user.organization_id).first_or_404()
    if not channel.enabled:
        return jsonify(error="Önce bildirim kanalını etkinleştirin."), 400
    from app.notifications import send_test_async
    send_test_async(current_app._get_current_object(), channel.id)
    return jsonify(status="queued")


@dashboard_bp.route("/integrations", methods=["GET", "POST"])
@organization_admin_required
def integrations():
    form = IntegrationForm()
    created_key = None
    key_application_id = None
    if form.validate_on_submit():
        domain = form.domain.data.strip()
        try:
            url = urlsplit(domain)
            valid_domain = url.scheme in ("http", "https") and url.hostname and url.username is None
        except ValueError:
            valid_domain = False
        if not valid_domain:
            flash("Web sitesi adresi http:// veya https:// ile başlamalıdır.", "danger")
        else:
            api_key = "authshield_" + secrets.token_urlsafe(32)
            application = Application(organization_id=current_user.organization_id, name=form.name.data.strip(), domain=domain, api_key_hash=hash_api_key(api_key), is_active=True)
            db.session.add(application)
            try:
                db.session.commit()
                created_key = api_key
                key_application_id = application.id
                flash("Web sitesi oluşturuldu. API anahtarını şimdi güvenli bir yere kaydedin.", "success")
            except SQLAlchemyError:
                db.session.rollback()
                flash("Uygulama oluşturulurken bir hata oluştu. Lütfen tekrar deneyin.", "danger")

    return render_integrations(form, created_key, key_application_id)


@dashboard_bp.route("/integrations/<int:application_id>/reissue", methods=["POST"])
@organization_admin_required
def reissue_api_key(application_id):
    application = organization_applications().filter_by(id=application_id).first_or_404()
    api_key = "authshield_" + secrets.token_urlsafe(32)
    application.api_key_hash = hash_api_key(api_key)
    application.is_active = True
    db.session.commit()
    flash("API anahtarı yenilendi. Yeni anahtarı güvenli saklayın.", "success")
    return render_integrations(IntegrationForm(formdata=None), api_key, application.id)


@dashboard_bp.route("/integrations/<int:application_id>/cancel", methods=["POST"])
@organization_admin_required
def cancel_application(application_id):
    application = organization_applications().filter_by(id=application_id).first_or_404()
    application.is_active = False
    db.session.commit()
    flash("API anahtarı ve uygulama iptal edildi.", "success")
    return redirect(url_for("dashboard.integrations"))


@dashboard_bp.route("/page/<page_name>")
@organization_admin_required
def coming_soon(page_name):
    titles = {"alarms": "Alarmlar", "reports": "Analiz ve Raporlar", "ip-management": "IP Yönetimi", "rules": "Tespit Kuralları", "ai-model": "Yapay Zekâ Modeli", "settings": "Sistem Ayarları"}
    if page_name not in titles:
        abort(404)
    if page_name == "alarms":
        return redirect(url_for("dashboard.alerts"))
    replacements = {"reports": "dashboard.reports", "ip-management": "dashboard.ip_management",
                    "rules": "dashboard.detection_rules", "ai-model": "dashboard.ai_model",
                    "settings": "dashboard.settings"}
    if page_name in replacements:
        return redirect(url_for(replacements[page_name]))
    return render_template("dashboard/coming_soon.html", title=titles[page_name])


@dashboard_bp.route("/api/events")
@organization_admin_required
def api_events():
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = min(max(request.args.get("per_page", 20, type=int), 1), 100)
    search = request.args.get("search", "", type=str).strip()
    success_filter = request.args.get("success", "", type=str).strip().lower()

    query = LoginEvent.query.join(Application).filter(Application.organization_id == current_user.organization_id)
    if search:
        pattern = f"%{search}%"
        query = query.filter(db.or_(LoginEvent.username.ilike(pattern), LoginEvent.ip_address.ilike(pattern), Application.name.ilike(pattern)))
    if success_filter in ("success", "failed"):
        query = query.filter(LoginEvent.success.is_(success_filter == "success"))

    pagination = query.order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).paginate(page=page, per_page=per_page, error_out=False)
    events = [{"id": event.id, "timestamp": event.timestamp.replace(tzinfo=timezone.utc).isoformat(), "application": event.application.name, "event_id": event.event_id, "ip_address": event.ip_address, "username": event.username, "success": event.success} for event in pagination.items]
    return jsonify({"events": events, "page": pagination.page, "pages": pagination.pages, "total": pagination.total})


@dashboard_bp.route("/api/dashboard-stats")
@organization_admin_required
def api_stats():
    stats = dashboard_stats()
    stats["recent"] = [
        {"id": event.id, "timestamp": format_tr(event.timestamp), "ip_address": event.ip_address,
         "username": event.username, "success": event.success}
        for event in stats["recent"]
    ]
    return jsonify(stats)


@dashboard_bp.route("/api/v1/events/login", methods=["POST"])
@csrf.exempt
def receive_login_event():
    body_limit = 16 * 1024
    # Read at most one extra byte to detect an oversized stream without Content-Length.
    request.max_content_length = body_limit + 1
    if request.content_length is not None and request.content_length > body_limit:
        raise RequestEntityTooLarge()

    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return jsonify({"error": "Geçersiz veya eksik Bearer API anahtarı."}), 401
    api_key = authorization[7:].strip()
    if not api_key or len(api_key) > 256:
        return jsonify({"error": "Geçersiz API anahtarı."}), 401

    key_hash = hash_api_key(api_key)
    application = Application.query.filter_by(api_key_hash=key_hash, is_active=True).first()
    if not application:
        return jsonify({"error": "Geçersiz veya iptal edilmiş API anahtarı."}), 401
    retry_after = consume_limit("ingestion", application.id, 60, 60)
    if retry_after is not None:
        return jsonify(error="İstek sınırı aşıldı."), 429, {"Retry-After": str(retry_after)}
    if not request.is_json:
        return jsonify({"error": "İçerik türü application/json olmalıdır."}), 400

    if len(request.get_data()) > body_limit:
        raise RequestEntityTooLarge()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Geçerli bir JSON nesnesi gönderilmelidir."}), 400
    required = {"username", "ip_address", "timestamp", "success"}
    if not required <= data.keys() <= required | {"event_id"}:
        return jsonify({"error": "Beklenen alanlar: username, ip_address, timestamp, success."}), 400

    event_id = data.get("event_id")
    if "event_id" in data and (not isinstance(event_id, str) or not EVENT_ID.fullmatch(event_id)):
        return jsonify(error="event_id geçersiz."), 400

    username = data["username"]
    ip_address = data["ip_address"]
    timestamp = data["timestamp"]
    success = data["success"]
    if not isinstance(username, str) or not 1 <= len(username.strip()) <= 80:
        return jsonify({"error": "username geçerli bir metin olmalıdır."}), 400
    if not isinstance(ip_address, str) or len(ip_address) > 45:
        return jsonify({"error": "ip_address geçerli bir metin olmalıdır."}), 400
    try:
        address = ipaddress.ip_address(ip_address)
        if "%" in ip_address:
            raise ValueError("Scoped IP")
        ip_address = str(address)
    except ValueError:
        return jsonify({"error": "Geçerli bir IP adresi gönderilmelidir."}), 400
    if not isinstance(success, bool):
        return jsonify({"error": "success boolean olmalıdır."}), 400
    if not isinstance(timestamp, str) or not TIMESTAMP.fullmatch(timestamp):
        return jsonify({"error": "timestamp ISO 8601 UTC metni olmalıdır."}), 400
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (OverflowError, ValueError):
        return jsonify({"error": "timestamp ISO 8601 formatında olmalıdır."}), 400

    if parsed > utc_now() + timedelta(minutes=5):
        return jsonify(error="timestamp en fazla 5 dakika ileride olabilir."), 400

    application_id = application.id
    event = LoginEvent(application_id=application_id, event_id=event_id, username=username.strip(),
                       ip_address=ip_address, timestamp=parsed, success=success)
    try:
        # Recheck authorization in the write transaction in case the key changed
        # while the request was being validated.
        accepted = db.session.execute(update(Application).where(
            Application.id == application_id, Application.api_key_hash == key_hash,
            Application.is_active.is_(True),
        ).values(last_event_at=utc_now()))
        if accepted.rowcount != 1:
            db.session.rollback()
            return jsonify(error="Geçersiz veya iptal edilmiş API anahtarı."), 401
        db.session.add(event)
        db.session.flush()
        from app.notifications import enqueue_alert
        before_alerts = {alert.id: alert.severity for alert in Alert.query.filter_by(
            organization_id=application.organization_id, application_id=application_id,
            status="open").all()}
        changed_alerts = []
        for detector in (detect_brute_force, detect_account_takeover, detect_ml_brute_force):
            savepoint = db.session.begin_nested()
            try:
                detected = detector(event)
            except Exception as error:
                savepoint.rollback()
                current_app.logger.error("Login event detector failed (%s).", type(error).__name__)
            else:
                savepoint.commit()
                if detected is not None:
                    changed_alerts.append(detected)
        db.session.commit()
        severity_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        for alert_id in {alert.id for alert in changed_alerts if alert.id is not None}:
            alert = db.session.get(Alert, alert_id)
            previous = before_alerts.get(alert_id)
            if alert and (previous is None or severity_rank.get(alert.severity, 0) > severity_rank.get(previous, 0)):
                try:
                    enqueue_alert(current_app._get_current_object(), alert_id)
                except Exception as error:
                    current_app.logger.error("Notification enqueue failed (%s).", type(error).__name__)
    except IntegrityError:
        db.session.rollback()
        existing = LoginEvent.query.filter_by(application_id=application_id, event_id=event_id).first() if event_id else None
        if existing:
            if (existing.username, existing.ip_address, existing.timestamp, existing.success) == (
                username.strip(), ip_address, parsed, success
            ):
                return jsonify(id=existing.id, status="duplicate"), 200
            return jsonify(error="event_id farklı bir olay için kullanılmış."), 409
        return jsonify(error="Olay kaydedilirken bir hata oluştu."), 500
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="Olay kaydedilirken bir hata oluştu."), 500
    return jsonify({"id": event.id, "status": "recorded"}), 201


@dashboard_bp.get("/api/v1/blocklist")
@csrf.exempt
def recommended_blocklist():
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return jsonify(error="Geçersiz veya eksik Bearer API anahtarı."), 401
    raw_key = authorization[7:].strip()
    if not raw_key or len(raw_key) > 256:
        return jsonify(error="Geçersiz API anahtarı."), 401
    application = Application.query.filter_by(api_key_hash=hash_api_key(raw_key), is_active=True).first()
    if application is None:
        return jsonify(error="Geçersiz veya iptal edilmiş API anahtarı."), 401
    retry = consume_limit("blocklist", application.id, 60, 60)
    if retry is not None:
        return jsonify(error="İstek sınırı aşıldı."), 429, {"Retry-After": str(retry)}
    now = utc_now()
    items = {}
    for record in ManagedIP.query.filter_by(organization_id=application.organization_id,
            action="blocklist", is_active=True).all():
        items[record.ip_address] = {"ip_address": record.ip_address,
            "reason": record.reason or "Şirket IP kayıt listesi", "timestamp": record.created_at.isoformat() + "Z"}
    recent = Alert.query.filter_by(organization_id=application.organization_id,
        severity="critical").filter(Alert.last_event_at >= now - timedelta(hours=1),
        Alert.source_ip.isnot(None)).all()
    for alert in recent:
        items.setdefault(alert.source_ip, {"ip_address": alert.source_ip,
            "reason": f"Kritik alarm: {alert.title}", "timestamp": alert.last_event_at.isoformat() + "Z"})
    return jsonify(items=list(items.values()), generated_at=now.isoformat() + "Z",
        notice="AuthShield engellemeyi kendisi uygulamaz, öneri sunar.")
