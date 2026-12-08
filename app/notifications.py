"""Best-effort asynchronous notifications for committed alert changes."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import smtplib
import ssl
import socket
import threading
import time
from email.message import EmailMessage
from flask import current_app
from datetime import timedelta
from urllib.parse import urlsplit
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app import db
from app.models import Alert, NotificationChannel, NotificationLog, utc_now

_queue = queue.Queue(maxsize=1000)
_worker_lock = threading.Lock()
_worker_started = False
_SEVERITIES = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class NotificationDeliveryError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _derive(key, label, nonce, length):
    output = b""
    counter = 0
    while len(output) < length:
        output += hmac.new(key, label + nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return output[:length]


def encrypt_secret(value, encryption_key=None):
    raw_key = (encryption_key or os.environ.get("SECRET_KEY", "")).encode()
    if not raw_key:
        raise ValueError("Application encryption key is unavailable.")
    key = hashlib.sha256(raw_key).digest()
    nonce = os.urandom(16)
    raw = value.encode()
    cipher = bytes(left ^ right for left, right in zip(raw, _derive(key, b"enc", nonce, len(raw))))
    tag = hmac.new(key, b"auth" + nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode()


def decrypt_secret(value, encryption_key=None):
    raw_key = (encryption_key or os.environ.get("SECRET_KEY", "")).encode()
    key = hashlib.sha256(raw_key).digest()
    raw = base64.urlsafe_b64decode(value.encode())
    nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
    expected = hmac.new(key, b"auth" + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Stored notification secret could not be verified.")
    return bytes(left ^ right for left, right in zip(cipher, _derive(key, b"enc", nonce, len(cipher)))).decode()


def validate_webhook_target(target):
    try:
        parsed = urlsplit(target)
        port = parsed.port
    except ValueError as error:
        raise ValueError("Webhook adresi geçersiz.") from error
    allow_http = os.getenv("AUTHSHIELD_ALLOW_INSECURE_WEBHOOKS") == "1" and (current_app.debug or current_app.testing)
    if parsed.scheme != "https" and not (allow_http and parsed.scheme == "http"):
        raise ValueError("Webhook adresi HTTPS olmalıdır.")
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Webhook adresi geçersiz.")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, port or (443 if parsed.scheme == "https" else 80))}
        if not addresses:
            raise ValueError("Webhook adresi çözümlenemedi.")
        if any((ip := ipaddress.ip_address(address)).is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified for address in addresses):
            raise ValueError("Webhook adresi özel veya yerel ağa yönlenemez.")
    except OSError as error:
        raise ValueError("Webhook adresi çözümlenemedi.") from error
    return target


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post_webhook(channel, body):
    target = validate_webhook_target(channel.target)
    secret = decrypt_secret(channel.secret_encrypted, current_app.config.get("SECRET_KEY")) if channel.secret_encrypted else ""
    encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    signature = hmac.new(secret.encode(), encoded, hashlib.sha256).hexdigest()
    request = Request(target, data=encoded, headers={"Content-Type": "application/json",
        "X-AuthShield-Signature": "sha256=" + signature}, method="POST")
    try:
        response = build_opener(_NoRedirect()).open(request, timeout=4)
        return response.status
    except HTTPError as error:
        raise NotificationDeliveryError(f"webhook HTTP {error.code}", error.code) from error
    except Exception as error:
        raise NotificationDeliveryError(f"webhook {type(error).__name__}") from error


def _send_email(channel, body):
    settings = {name: os.getenv(name) for name in
        ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM")}
    if not all(settings.values()):
        raise RuntimeError("email_not_configured")
    message = EmailMessage()
    message["Subject"] = f"AuthShield alarm: {body['title']}"
    message["From"], message["To"] = settings["SMTP_FROM"], channel.target
    message.set_content(body["text"] + "\n" + body["panel_url"])
    with smtplib.SMTP(settings["SMTP_HOST"], int(settings["SMTP_PORT"]), timeout=6) as smtp:
        smtp.ehlo()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        smtp.login(settings["SMTP_USER"], settings["SMTP_PASSWORD"])
        smtp.send_message(message)
    return None


def _deliver(app, alert_id, channel_ids, body):
    with app.app_context():
        for channel_id in channel_ids:
            for attempt in range(3):
                channel = NotificationChannel.query.filter_by(id=channel_id, enabled=True).first()
                if channel is None:
                    break
                recent = NotificationLog.query.filter_by(alert_id=alert_id, channel_id=channel_id).filter(
                    NotificationLog.created_at >= utc_now() - timedelta(minutes=1)).first()
                if recent:
                    break
                try:
                    if channel.type == "webhook":
                        status = _post_webhook(channel, body)
                    else:
                        status = _send_email(channel, body)
                    db.session.add(NotificationLog(alert_id=alert_id, channel_id=channel_id,
                        status="delivered", http_status=status, error_short=""))
                    db.session.commit()
                    break
                except Exception as error:
                    db.session.rollback()
                    if attempt < 2:
                        time.sleep(0.25 * (attempt + 1))
                        continue
                    db.session.add(NotificationLog(alert_id=alert_id, channel_id=channel_id,
                        status="failed", http_status=getattr(error, "status", None),
                        error_short=("email_not_configured" if str(error) == "email_not_configured" else type(error).__name__)))
                    db.session.commit()


def _run():
    while True:
        queued_app, alert_id, channel_ids, body = _queue.get()
        try:
            _deliver(queued_app, alert_id, channel_ids, body)
        finally:
            _queue.task_done()


def enqueue_alert(app, alert_id):
    global _worker_started
    with app.app_context():
        alert = db.session.get(Alert, alert_id)
        if alert is None:
            return
        channels = NotificationChannel.query.filter_by(organization_id=alert.organization_id, enabled=True).all()
        channels = [channel for channel in channels if _SEVERITIES.get(alert.severity, 99) >= _SEVERITIES.get(channel.min_severity, 1)]
        channel_ids = [channel.id for channel in channels]
        if not channel_ids:
            return
        body = {"id": alert.id, "title": alert.title, "severity": alert.severity,
            "risk_score": alert.risk_score, "source_ip": alert.source_ip, "username": alert.username,
            "event_count": alert.event_count, "panel_url": app.config.get("AUTHSHIELD_PUBLIC_API_URL", "") + "/alerts",
            "text": f"{alert.severity}: {alert.title} ({alert.source_ip or 'IP yok'})"}
        try:
            _queue.put_nowait((app, alert.id, channel_ids, body))
        except queue.Full:
            app.logger.error("Notification queue is full; alert %s was not queued.", alert.id)
    with _worker_lock:
        if not _worker_started:
            threading.Thread(target=_run, daemon=True, name="authshield-notifications").start()
            _worker_started = True


def send_test_async(app, channel_id):
    def work():
        with app.app_context():
            channel = NotificationChannel.query.filter_by(id=channel_id, enabled=True).first()
            if channel is None:
                return
            body = {"id": None, "title": "AuthShield test bildirimi", "severity": "medium",
                "risk_score": 0, "source_ip": None, "username": None, "event_count": 0,
                "panel_url": app.config.get("AUTHSHIELD_PUBLIC_API_URL", "") + "/alerts",
                "text": "AuthShield test bildirimi; bağlantı ayarları doğrulanıyor."}
            try:
                _post_webhook(channel, body) if channel.type == "webhook" else _send_email(channel, body)
            except Exception as error:
                app.logger.error("Test notification failed (%s).", type(error).__name__)
    threading.Thread(target=work, daemon=True, name="authshield-notification-test").start()
