"""A localhost-only login demo that reports password-free events to AuthShield."""
import csv
from datetime import datetime, timezone
import hmac
import ipaddress
import io
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

from dotenv import load_dotenv
from flask import Flask, abort, flash, make_response, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFProtect

from demo_app.storage import (
    all_events_for_export, initialize_store, list_events, record_event,
    update_delivery_status,
)

load_dotenv()

DEFAULT_ENDPOINT = "http://127.0.0.1:5000/api/v1/events/login"
MAX_BRUTE_FORCE_ATTEMPTS = 20


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _local_authshield_endpoint(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
            return False
        if parsed.path != "/api/v1/events/login" or parsed.query or parsed.fragment:
            return False
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return False
        hostname = parsed.hostname
        if hostname and hostname.lower() == "localhost":
            return True
        return ipaddress.ip_address(hostname).is_loopback
    except (AttributeError, TypeError, ValueError):
        return False


def _send_event(endpoint, api_key, username, ip_address, success, event_id, timestamp):
    """Send only the existing SOC API fields; no password is accepted here."""
    if not _local_authshield_endpoint(endpoint):
        return False, "AuthShield endpoint yalnÄ±zca localhost adresi olabilir."
    payload = {
        "username": username,
        "ip_address": ip_address,
        "timestamp": timestamp,
        "success": success,
        "event_id": event_id,
    }
    request_object = Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with build_opener(_NoRedirect()).open(request_object, timeout=3) as response:
            if response.status in (200, 201):
                return True, "AuthShield olayÄ± kaydetti."
            return False, f"AuthShield HTTP {response.status} yanÄ±tÄ± verdi."
    except HTTPError as error:
        return False, f"AuthShield HTTP {error.code} yanÄ±tÄ± verdi."
    except (URLError, TimeoutError, OSError):
        return False, "AuthShield'a ulaÅŸÄ±lamadÄ±; kayÄ±t yerel veri setinde tutuldu."


def _is_loopback_request():
    try:
        peer = ipaddress.ip_address(request.remote_addr or "")
        host = urlsplit("//" + request.host).hostname
        host_is_local = bool(host and host.lower() == "localhost")
        if not host_is_local:
            host_is_local = ipaddress.ip_address(host).is_loopback
        return peer.is_loopback and host_is_local
    except (AttributeError, TypeError, ValueError):
        return False


def create_app(config=None):
    app = Flask(__name__, template_folder="templates")
    app.config.from_mapping(
        SECRET_KEY=os.getenv("DEMO_SECRET_KEY") or os.urandom(32),
        DEMO_USERNAME=os.getenv("DEMO_USERNAME", ""),
        DEMO_PASSWORD=os.getenv("DEMO_PASSWORD", ""),
        DEMO_APPLICATION_NAME=os.getenv("DEMO_APPLICATION_NAME", "AuthShield Demo Login"),
        DEMO_EVENTS_DB=os.getenv(
            "DEMO_EVENTS_DB", os.path.join(os.path.dirname(__file__), "..", "instance", "demo_login_events.sqlite3")
        ),
        AUTHSHIELD_API_KEY=os.getenv("AUTHSHIELD_API_KEY", ""),
        AUTHSHIELD_ENDPOINT=os.getenv("AUTHSHIELD_ENDPOINT", DEFAULT_ENDPOINT),
        EVENT_SENDER=None,
    )
    if config:
        app.config.update(config)
    app.config["DEMO_EVENTS_DB"] = str(initialize_store(app.config["DEMO_EVENTS_DB"]))
    CSRFProtect(app)

    @app.before_request
    def require_loopback():
        if not _is_loopback_request():
            abort(403)

    def save_attempt(username, authenticated, attack_label, source):
        configured_key = app.config["AUTHSHIELD_API_KEY"]
        endpoint = app.config["AUTHSHIELD_ENDPOINT"]
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        event = {
            "event_id": str(uuid4()),
            "timestamp": timestamp,
            "ip_address": request.remote_addr or "127.0.0.1",
            "application": app.config["DEMO_APPLICATION_NAME"],
            "username": username or "(empty)",
            "success": bool(authenticated),
            "attack_label": attack_label,
            "source": source,
        }
        record_event(app.config["DEMO_EVENTS_DB"], event)
        if not configured_key:
            return False, "AUTHSHIELD_API_KEY yapÄ±landÄ±rÄ±lmamÄ±ÅŸ; olay yerel olarak kaydedildi."
        if not _local_authshield_endpoint(endpoint):
            return False, "AuthShield endpoint yalnÄ±zca localhost adresi olabilir; olay yerel kaydedildi."
        sender = app.config.get("EVENT_SENDER") or _send_event
        delivered, message = sender(
            endpoint, configured_key, event["username"], event["ip_address"],
            event["success"], event["event_id"], event["timestamp"],
        )
        update_delivery_status(app.config["DEMO_EVENTS_DB"], event["event_id"], delivered)
        return delivered, message

    def check_credentials(username, password):
        configured_username = app.config["DEMO_USERNAME"]
        configured_password = app.config["DEMO_PASSWORD"]
        if not configured_username or not configured_password:
            return None
        return (
            hmac.compare_digest(username, configured_username)
            and hmac.compare_digest(password, configured_password)
        )

    @app.get("/")
    def index():
        return render_template("login.html")

    @app.post("/login")
    def login():
        username = request.form.get("username", "").strip()[:80]
        password = request.form.get("password", "")
        if not app.config["DEMO_USERNAME"] or not app.config["DEMO_PASSWORD"]:
            flash("DEMO_USERNAME ve DEMO_PASSWORD ortam deÄŸiÅŸkenlerini ayarlayÄ±n.", "danger")
            return render_template("login.html"), 503
        authenticated = check_credentials(username, password)
        delivered, message = save_attempt(username, authenticated, "normal", "login_form")
        if authenticated:
            flash("Demo giriÅŸi baÅŸarÄ±lÄ±. " + message, "success" if delivered else "warning")
        else:
            flash("Demo giriÅŸi baÅŸarÄ±sÄ±z. " + message, "danger" if delivered else "warning")
        return render_template("login.html"), 200 if delivered else 502

    @app.get("/events")
    def events():
        return render_template("events.html", events=list_events(app.config["DEMO_EVENTS_DB"]))

    @app.get("/events.csv")
    def events_csv():
        fields = [
            "timestamp_utc", "ip_address", "application", "username", "success",
            "attack_label", "source", "authshield_delivered", "event_id",
        ]
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for row in all_events_for_export(app.config["DEMO_EVENTS_DB"]):
            safe_row = dict(row)
            for field in ("application", "username"):
                value = str(safe_row[field])
                if value.startswith(("=", "+", "-", "@", "\t", "\r")):
                    safe_row[field] = "'" + value
            writer.writerow(safe_row)
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = "attachment; filename=authshield_demo_events.csv"
        return response

    @app.route("/tools/brute-force", methods=["GET", "POST"])
    def brute_force_tool():
        if request.method == "GET":
            return render_template("tools.html", max_attempts=MAX_BRUTE_FORCE_ATTEMPTS)
        username = request.form.get("username", "").strip()[:80]
        try:
            count = int(request.form.get("count", ""))
        except ValueError:
            count = 0
        if not username or not 1 <= count <= MAX_BRUTE_FORCE_ATTEMPTS:
            flash(f"KullanÄ±cÄ± adÄ± girin ve 1-{MAX_BRUTE_FORCE_ATTEMPTS} arasÄ±nda deneme seÃ§in.", "danger")
            return render_template("tools.html", max_attempts=MAX_BRUTE_FORCE_ATTEMPTS), 400
        if not app.config["DEMO_PASSWORD"]:
            flash("DEMO_PASSWORD yapÄ±landÄ±rÄ±lmamÄ±ÅŸ.", "danger")
            return render_template("tools.html", max_attempts=MAX_BRUTE_FORCE_ATTEMPTS), 503

        delivered_count = 0
        for _ in range(count):
            # Deliberately wrong value exists only in memory and is never persisted or sent.
            _generated_wrong_password = app.config["DEMO_PASSWORD"] + "-controlled-invalid"
            authenticated = check_credentials(username, _generated_wrong_password)
            delivered, _message = save_attempt(username, authenticated, "brute_force", "brute_force_tool")
            delivered_count += int(delivered)
        flash(
            f"{count} kontrollÃ¼ baÅŸarÄ±sÄ±z deneme yerel olarak kaydedildi; "
            f"{delivered_count} olay AuthShield API'sine iletildi.", "success",
        )
        return redirect(url_for("events"))

    return app
