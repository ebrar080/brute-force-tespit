import hashlib
import time
from functools import wraps

from flask import abort
from flask_login import current_user, login_required
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.sqlite import insert

from app import db
from app.models import RateLimit


def organization_admin_required(view):
    @login_required
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def consume_limit(scope, identity, limit, seconds):
    """Atomically enforce a bounded two-bucket weighted sliding window."""
    now = int(time.time())
    bucket = now // seconds
    elapsed = now % seconds
    expires = (bucket + 2) * seconds
    retry_after = max(1, seconds - elapsed)
    table = RateLimit.__table__
    with db.engine.begin() as connection:
        # The first write serializes concurrent workers before the capacity check.
        connection.execute(delete(table).where(table.c.expires <= now))
        current_key = hashlib.sha256(f"{scope}:{identity}:{bucket}".encode()).hexdigest()
        previous_key = hashlib.sha256(f"{scope}:{identity}:{bucket - 1}".encode()).hexdigest()
        current_count = connection.scalar(select(table.c.count).where(table.c.key == current_key)) or 0
        previous_count = connection.scalar(select(table.c.count).where(table.c.key == previous_key)) or 0
        previous_weight = max(0, seconds - elapsed - 1) / seconds
        weighted_count = current_count + previous_count * previous_weight
        if current_count == 0 and connection.scalar(select(func.count()).select_from(table)) >= 10000:
            return retry_after
        if weighted_count >= limit:
            return retry_after
        statement = insert(table).values(key=current_key, expires=expires, count=1)
        connection.execute(statement.on_conflict_do_update(
            index_elements=[table.c.key], set_={"count": table.c.count + 1, "expires": expires}
        ))
    return None
