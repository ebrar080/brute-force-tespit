from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app import db


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Organization(db.Model):
    __tablename__ = "organizations"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    users = db.relationship("User", back_populates="organization", cascade="all, delete-orphan")
    applications = db.relationship("Application", back_populates="organization", cascade="all, delete-orphan")


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    full_name = db.Column(db.String(160), nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="organization_admin")
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    organization = db.relationship("Organization", back_populates="users")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "organization_admin"


class Application(db.Model):
    __tablename__ = "applications"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    domain = db.Column(db.String(255), nullable=False, index=True)
    api_key_hash = db.Column(db.String(64), unique=True, nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    last_event_at = db.Column(db.DateTime, nullable=True)

    organization = db.relationship("Organization", back_populates="applications")
    events = db.relationship("LoginEvent", back_populates="application", cascade="all, delete-orphan")


class LoginEvent(db.Model):
    __tablename__ = "login_events"
    __table_args__ = (
        db.Index("ux_login_events_application_event_id", "application_id", "event_id", unique=True),
        db.Index("ix_login_events_app_ip_timestamp", "application_id", "ip_address", "timestamp"),
        db.Index("ix_login_events_app_username_timestamp", "application_id", "username", "timestamp"),
    )

    id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(db.Integer, db.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    username = db.Column(db.String(80), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)
    event_id = db.Column(db.String(128), nullable=True)
    received_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    success = db.Column(db.Boolean, nullable=False, index=True)

    application = db.relationship("Application", back_populates="events")


class Alert(db.Model):
    __tablename__ = "alerts"
    __table_args__ = (
        db.Index("ix_alerts_organization_status_created", "organization_id", "status", "created_at"),
        db.Index("ix_alerts_organization_status_risk", "organization_id", "status", "risk_score"),
        db.Index("ix_alerts_application_id", "application_id"),
        db.Index("ix_alerts_rule_key", "rule_key"),
        db.Index("ix_alerts_source_ip", "source_ip"),
    )

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    application_id = db.Column(db.Integer, db.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False)
    rule_key = db.Column(db.String(80), nullable=False)
    title = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    severity = db.Column(db.String(20), nullable=False, default="medium")
    status = db.Column(db.String(20), nullable=False, default="open")
    source_ip = db.Column(db.String(45), nullable=True)
    username = db.Column(db.String(80), nullable=True)
    first_event_at = db.Column(db.DateTime, nullable=False)
    last_event_at = db.Column(db.DateTime, nullable=False)
    event_count = db.Column(db.Integer, nullable=False, default=1)
    # Explainable triage score; model probability is stored separately.
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    ml_probability = db.Column(db.Float, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now, onupdate=utc_now)


class ManagedIP(db.Model):
    """Company-scoped IP tracking record; this does not change firewall rules."""
    __tablename__ = "managed_ips"
    __table_args__ = (
        db.UniqueConstraint("organization_id", "ip_address", name="uq_managed_ips_org_ip"),
        db.Index("ix_managed_ips_org_active", "organization_id", "is_active"),
    )

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    action = db.Column(db.String(20), nullable=False, default="watch")
    reason = db.Column(db.String(500), nullable=False, default="")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    trusted = db.Column(db.Boolean, nullable=False, default=False)


class OrganizationRuleSetting(db.Model):
    __tablename__ = "organization_rule_settings"
    __table_args__ = (db.UniqueConstraint("organization_id", "rule_key", name="uq_org_rule_setting"),)

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_key = db.Column(db.String(80), nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    failed_login_threshold = db.Column(db.Integer, nullable=False)
    window_seconds = db.Column(db.Integer, nullable=False)


class NotificationChannel(db.Model):
    __tablename__ = "notification_channels"
    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    type = db.Column(db.String(20), nullable=False)
    target = db.Column(db.String(1000), nullable=False)
    secret_encrypted = db.Column(db.Text, nullable=True)
    min_severity = db.Column(db.String(20), nullable=False, default="medium")
    enabled = db.Column(db.Boolean, nullable=False, default=True)


class NotificationLog(db.Model):
    __tablename__ = "notification_log"
    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    channel_id = db.Column(db.Integer, db.ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False)
    http_status = db.Column(db.Integer, nullable=True)
    error_short = db.Column(db.String(160), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)


class RateLimit(db.Model):
    __tablename__ = "rate_limits"

    key = db.Column(db.String(64), primary_key=True)
    expires = db.Column(db.Integer, nullable=False, index=True)
    count = db.Column(db.Integer, nullable=False)
