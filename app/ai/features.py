"""Feature extraction for one application's source-IP event window."""
from datetime import timedelta, timezone

from app.models import LoginEvent


FEATURE_NAMES = (
    "failed_login_count",
    "success_count",
    "failure_ratio",
    "attempts_per_minute",
    "unique_username_count",
)
WINDOW_SECONDS = 60


def _utc_naive(value):
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def features_from_events(events):
    """Convert LoginEvent-like objects to an explicit numeric feature mapping."""
    items = list(events)
    attempts = len(items)
    failed = sum(not item.success for item in items)
    successful = attempts - failed
    return {
        "failed_login_count": failed,
        "success_count": successful,
        "failure_ratio": failed / attempts if attempts else 0.0,
        "attempts_per_minute": attempts * 60.0 / WINDOW_SECONDS,
        "unique_username_count": len({item.username for item in items}),
    }


def features_for_login_event(session, login_event, window_seconds=WINDOW_SECONDS):
    """Build prediction features using only the event's app/IP and recent window."""
    timestamp = _utc_naive(login_event.timestamp)
    events = session.query(LoginEvent).filter(
        LoginEvent.application_id == login_event.application_id,
        LoginEvent.ip_address == login_event.ip_address,
        LoginEvent.timestamp >= timestamp - timedelta(seconds=window_seconds),
        LoginEvent.timestamp <= timestamp,
    ).all()
    return features_from_events(events)
