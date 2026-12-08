"""Local, password-free storage for demo login events."""
import sqlite3
from pathlib import Path


_SCHEMA = """
CREATE TABLE IF NOT EXISTS demo_login_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    application TEXT NOT NULL,
    username TEXT NOT NULL,
    success INTEGER NOT NULL CHECK (success IN (0, 1)),
    attack_label TEXT NOT NULL CHECK (attack_label IN ('normal', 'brute_force')),
    source TEXT NOT NULL CHECK (source IN ('login_form', 'brute_force_tool')),
    authshield_delivered INTEGER NOT NULL DEFAULT 0 CHECK (authshield_delivered IN (0, 1))
)
"""


def initialize_store(database_path):
    path = Path(database_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path, timeout=5) as connection:
        connection.execute(_SCHEMA)
        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_demo_events_time ON demo_login_events(timestamp_utc)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_demo_events_label_time "
            "ON demo_login_events(attack_label, timestamp_utc)"
        )
    return path


def record_event(database_path, event):
    """Persist only event metadata. Passwords are not accepted by this API."""
    path = Path(database_path).expanduser().resolve()
    with sqlite3.connect(path, timeout=5) as connection:
        connection.execute(
            """INSERT INTO demo_login_events (
                   event_id, timestamp_utc, ip_address, application, username,
                   success, attack_label, source, authshield_delivered
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)""",
            (
                event["event_id"], event["timestamp"], event["ip_address"],
                event["application"], event["username"], int(event["success"]),
                event["attack_label"], event["source"],
            ),
        )


def update_delivery_status(database_path, event_id, delivered):
    path = Path(database_path).expanduser().resolve()
    with sqlite3.connect(path, timeout=5) as connection:
        connection.execute(
            "UPDATE demo_login_events SET authshield_delivered = ? WHERE event_id = ?",
            (int(bool(delivered)), event_id),
        )


def list_events(database_path, limit=200):
    path = Path(database_path).expanduser().resolve()
    with sqlite3.connect(path, timeout=5) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT event_id, timestamp_utc, ip_address, application, username,
                      success, attack_label, source, authshield_delivered
               FROM demo_login_events ORDER BY id DESC LIMIT ?""",
            (int(limit),),
        ).fetchall()
    return [dict(row) for row in rows]


def all_events_for_export(database_path):
    """Read all rows in chronological order for local CSV export."""
    path = Path(database_path).expanduser().resolve()
    with sqlite3.connect(path, timeout=5) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT timestamp_utc, ip_address, application, username, success,
                      attack_label, source, authshield_delivered, event_id
               FROM demo_login_events ORDER BY id"""
        ).fetchall()
    return [dict(row) for row in rows]
