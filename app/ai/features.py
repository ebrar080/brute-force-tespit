"""Feature extraction for one application's source-IP event window."""
from datetime import timedelta, timezone
from sqlalchemy import and_, or_

from app.models import LoginEvent


FEATURE_NAMES = (
    "failed_login_count",
    "success_count",
    "failure_ratio",
    "attempts_per_minute",
    "unique_username_count",
    "avg_gap_seconds",
    "failed_last_5min",
    "is_new_ip",
    "failure_trend",
)
FEATURE_VERSION = 2
WINDOW_SECONDS = 60


def _utc_naive(value):
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def features_from_events(events, is_new_ip=0, failed_last_5min=None):
    """Convert LoginEvent-like objects to an explicit numeric feature mapping."""
    items = list(events)
    attempts = len(items)
    failed = sum(not item.success for item in items)
    successful = attempts - failed
    timed_items = [item for item in items if hasattr(item, "timestamp") and item.timestamp is not None]
    ordered = sorted(timed_items, key=lambda item: item.timestamp)
    if len(ordered) > 1:
        observed_seconds = (ordered[-1].timestamp - ordered[0].timestamp).total_seconds()
        attempts_per_minute = attempts * 60.0 / max(1.0, observed_seconds)
    else:
        attempts_per_minute = float(attempts)
    gaps = [(ordered[index].timestamp - ordered[index - 1].timestamp).total_seconds()
            for index in range(1, len(ordered))]
    if timed_items:
        middle = min(item.timestamp for item in timed_items) + (max(item.timestamp for item in timed_items) - min(item.timestamp for item in timed_items)) / 2
        first_half = sum(not item.success for item in timed_items if item.timestamp < middle)
        second_half = sum(not item.success for item in timed_items if item.timestamp >= middle)
    else:
        first_half = second_half = 0
    cutoff = max((item.timestamp for item in timed_items), default=None)
    return {
        "failed_login_count": failed,
        "success_count": successful,
        "failure_ratio": failed / attempts if attempts else 0.0,
        "attempts_per_minute": attempts_per_minute,
        "unique_username_count": len({item.username for item in items}),
        "avg_gap_seconds": sum(gaps) / len(gaps) if gaps else 0.0,
        "failed_last_5min": (sum(not item.success for item in timed_items if cutoff and item.timestamp >= cutoff - timedelta(minutes=5))
            if failed_last_5min is None else int(failed_last_5min)),
        "is_new_ip": int(bool(is_new_ip)),
        "failure_trend": second_half - first_half,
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
    new_ip = not session.query(LoginEvent.id).filter(
        LoginEvent.application_id == login_event.application_id,
        LoginEvent.ip_address == login_event.ip_address,
        LoginEvent.timestamp >= timestamp - timedelta(hours=24),
        or_(LoginEvent.timestamp < timestamp,
            and_(LoginEvent.timestamp == timestamp, LoginEvent.id < login_event.id)),
    ).first()
    failures_5m = session.query(LoginEvent.id).filter(
        LoginEvent.application_id == login_event.application_id,
        LoginEvent.ip_address == login_event.ip_address,
        LoginEvent.success.is_(False),
        LoginEvent.timestamp >= timestamp - timedelta(minutes=5),
        LoginEvent.timestamp <= timestamp,
    ).count()
    return features_from_events(events, is_new_ip=new_ip, failed_last_5min=failures_5m)
