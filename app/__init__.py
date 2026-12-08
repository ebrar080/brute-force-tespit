import os
import sqlite3
from urllib.parse import urlsplit

from sqlalchemy import event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from flask import Flask, jsonify, redirect, request, url_for
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from dotenv import load_dotenv

load_dotenv()

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Bu sayfaya erişmek için giriş yapmalısınız."
login_manager.login_message_category = "warning"


@event.listens_for(Engine, "connect")
def enable_sqlite_foreign_keys(connection, _):
    if isinstance(connection, sqlite3.Connection):
        connection.execute("PRAGMA foreign_keys=ON")


def create_app(config=None):
    app = Flask(__name__)
    production = os.getenv("APP_ENV", "development").lower() == "production"
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY"),
        AUTHSHIELD_PUBLIC_API_URL=os.getenv("AUTHSHIELD_PUBLIC_API_URL"),
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///authshield.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        WTF_CSRF_ENABLED=True,
    )
    if config:
        app.config.update(config)

    secret = app.config["SECRET_KEY"]
    if not secret or (not app.testing and len(secret) < 32):
        raise RuntimeError("SECRET_KEY must be set to a random secret of at least 32 characters.")
    if production:
        app.config["DEBUG"] = False

    public_url = (app.config["AUTHSHIELD_PUBLIC_API_URL"] or "").strip().rstrip("/")
    if public_url:
        try:
            parsed = urlsplit(public_url)
            valid_public_url = (
                parsed.scheme in ("http", "https")
                and parsed.hostname
                and parsed.username is None
                and "?" not in public_url
                and "#" not in public_url
                and not any(character.isspace() for character in public_url)
                and (parsed.port is None or 0 < parsed.port <= 65535)
            )
        except ValueError:
            valid_public_url = False
        if not valid_public_url:
            raise RuntimeError("AUTHSHIELD_PUBLIC_API_URL must be an HTTP(S) URL without credentials, query or fragment.")
    app.config["AUTHSHIELD_PUBLIC_API_URL"] = public_url

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Kimlik doğrulaması gereklidir."}), 401
        return redirect(url_for("auth.login"))

    from app import models

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(models.User, int(user_id))

    from app.auth.routes import auth_bp
    from app.dashboard.routes import dashboard_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    from app.dashboard.utils import format_tr
    app.jinja_env.filters["trdatetime"] = lambda value: format_tr(value)

    @app.after_request
    def prevent_sensitive_caching(response):
        if request.path in ("/", "/api/events", "/api/dashboard-stats"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(SQLAlchemyError)
    def database_unavailable(error):
        db.session.rollback()
        app.logger.error("Database operation failed (%s)", type(error).__name__)
        if request.path == "/api/dashboard-stats":
            return jsonify(database_status="Çevrimdışı", ingestion_status="Durum bilinmiyor"), 503
        if request.path.startswith("/api/"):
            return jsonify(error="Veritabanı geçici olarak kullanılamıyor."), 503
        return "Veritabanı geçici olarak kullanılamıyor.", 503

    @app.errorhandler(413)
    def too_large(error):
        if request.path.startswith("/api/"):
            return jsonify(error="İstek boyutu sınırı aşıldı."), 413
        return error

    @app.errorhandler(403)
    def forbidden(error):
        if request.path.startswith("/api/"):
            return jsonify(error="Şirket yöneticisi yetkisi gereklidir."), 403
        return app.jinja_env.get_template("errors/403.html").render(), 403

    @app.errorhandler(404)
    def not_found(error):
        return app.jinja_env.get_template("errors/404.html").render(), 404

    with app.app_context():
        schema = inspect(db.engine)
        if schema.has_table("login_events"):
            columns = {column["name"] for column in schema.get_columns("login_events")}
            indexes = {index["name"] for index in schema.get_indexes("login_events") if index["unique"]}
            if "event_id" not in columns or "ux_login_events_application_event_id" not in indexes:
                raise RuntimeError("Run the SQLite migrations before starting AuthShield AI.")
        if schema.has_table("alerts"):
            alert_columns = {column["name"] for column in schema.get_columns("alerts")}
            if not {"risk_score", "ml_probability"} <= alert_columns or not schema.has_table("managed_ips"):
                raise RuntimeError("Run migrate_v5.py before starting AuthShield AI.")
        if schema.has_table("managed_ips"):
            if "trusted" not in {column["name"] for column in schema.get_columns("managed_ips")}:
                raise RuntimeError("Run migrate_v6.py before starting AuthShield AI.")
        db.create_all()

    return app
