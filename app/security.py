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
    """Atomically count requests in a shared, bounded SQLite fixed window."""
    now = int(time.time())
    expires = (now // seconds + 1) * seconds
    retry_after = expires - now
    key = hashlib.sha256(f"{scope}:{identity}".encode()).hexdigest()
    table = RateLimit.__table__
    with db.engine.begin() as connection:
        # The first write serializes concurrent workers before the capacity check.
        connection.execute(delete(table).where(table.c.expires <= now))
        count = connection.scalar(select(table.c.count).where(table.c.key == key))
        if count is None and connection.scalar(select(func.count()).select_from(table)) >= 10000:
            return retry_after
        if count is not None and count >= limit:
            return retry_after
        statement = insert(table).values(key=key, expires=expires, count=1)
        connection.execute(statement.on_conflict_do_update(
            index_elements=[table.c.key], set_={"count": table.c.count + 1}
        ))
    return None
