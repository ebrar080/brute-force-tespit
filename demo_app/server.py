"""A small local login demo that reports authentication results to AuthShield."""
from datetime import datetime, timezone
import hmac
import ipaddress
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFProtect


load_dotenv()

DEFAULT_ENDPOINT = "http://127.0.0.1:5000/api/v1/events/login"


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
        hostname = parsed.hostname
        if hostname == "localhost":
            return True
        return ipaddress.ip_address(hostname).is_loopback
    except (AttributeError, ValueError):
        return False


def _send_event(endpoint, api_key, username, ip_address, success):
    payload = {
        "username": username,
        "ip_address": ip_address,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "success": success,
        "event_id": str(uuid4()),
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
        with build_opener(_NoRedirect()).open(request_object, timeout=4) as response:
            if response.status in (200, 201):
                return True, "AuthShield olayı kaydetti."
            return False, f"AuthShield HTTP {response.status} yanıtı verdi."
    except HTTPError as error:
        return False, f"AuthShield HTTP {error.code} yanıtı verdi."
    except (URLError, TimeoutError, OSError):
        return False, "AuthShield'a ulaşılamadı; giriş sonucu demo içinde gösteriliyor."


def create_app(config=None):
    app = Flask(__name__, template_folder="templates")
    app.config.from_mapping(
        SECRET_KEY=os.getenv("DEMO_SECRET_KEY") or os.urandom(32),
        DEMO_USERNAME=os.getenv("DEMO_USERNAME", ""),
        DEMO_PASSWORD=os.getenv("DEMO_PASSWORD", ""),
        AUTHSHIELD_API_KEY=os.getenv("AUTHSHIELD_API_KEY", ""),
        AUTHSHIELD_ENDPOINT=os.getenv("AUTHSHIELD_ENDPOINT", DEFAULT_ENDPOINT),
    )
    if config:
        app.config.update(config)
    csrf = CSRFProtect(app)

    @app.get("/")
    def index():
        return render_template("login.html")

    @app.post("/login")
    def login():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        configured_username = app.config["DEMO_USERNAME"]
        configured_password = app.config["DEMO_PASSWORD"]
        configured_key = app.config["AUTHSHIELD_API_KEY"]
        endpoint = app.config["AUTHSHIELD_ENDPOINT"]

        if not _local_authshield_endpoint(endpoint):
            flash("AuthShield endpoint yalnızca localhost adresi olabilir.", "danger")
            return render_template("login.html"), 400
        if not configured_username or not configured_password or not configured_key:
            flash("DEMO_USERNAME, DEMO_PASSWORD ve AUTHSHIELD_API_KEY ortam değişkenlerini ayarlayın.", "danger")
            return render_template("login.html"), 503

        valid_username = hmac.compare_digest(username, configured_username)
        valid_password = hmac.compare_digest(password, configured_password)
        authenticated = valid_username and valid_password
        client_ip = request.remote_addr or "127.0.0.1"
        delivered, delivery_message = _send_event(
            endpoint, configured_key, username or "(empty)", client_ip, authenticated,
        )

        if authenticated:
            flash("Demo girişi başarılı. " + delivery_message, "success" if delivered else "warning")
        else:
            flash("Demo girişi başarısız. " + delivery_message, "danger" if delivered else "warning")
        return render_template("login.html"), 200 if delivered else 502

    return app
