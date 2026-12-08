"""Back up and apply the additive AuthShield AI v6 schema migration."""
import argparse
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def backup_database(path, uri):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.backup-v6-{stamp}")
    descriptor = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    try:
        with closing(sqlite3.connect(uri + "?mode=ro", uri=True)) as source, closing(sqlite3.connect(backup)) as target:
            source.backup(target)
            if target.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise RuntimeError("Database backup failed its integrity check.")
    except Exception:
        backup.unlink(missing_ok=True)
        raise
    return backup


def migrate(database_path):
    path = Path(database_path).resolve()
    uri = path.as_uri()
    with closing(sqlite3.connect(uri + "?mode=rw", uri=True)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"organizations", "users", "applications", "alerts", "managed_ips"} <= tables:
            raise RuntimeError("An AuthShield v5 database is required.")
        changed = False
        columns = {row[1] for row in connection.execute("PRAGMA table_info(managed_ips)")}
        if "trusted" not in columns:
            backup = backup_database(path, uri); changed = True
            connection.execute("ALTER TABLE managed_ips ADD COLUMN trusted BOOLEAN NOT NULL DEFAULT 0")
        else:
            backup = None
        if "organization_rule_settings" not in tables:
            if not changed: backup = backup_database(path, uri)
            changed = True
            connection.execute("CREATE TABLE organization_rule_settings (id INTEGER PRIMARY KEY, organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE, rule_key VARCHAR(80) NOT NULL, enabled BOOLEAN NOT NULL DEFAULT 1, failed_login_threshold INTEGER NOT NULL, window_seconds INTEGER NOT NULL, CONSTRAINT uq_org_rule_setting UNIQUE(organization_id, rule_key))")
            connection.execute("CREATE INDEX ix_organization_rule_settings_organization_id ON organization_rule_settings(organization_id)")
        if "login_events" in tables:
            indexes = {row[1] for row in connection.execute("PRAGMA index_list(login_events)")}
            for name, columns in (("ix_login_events_app_ip_timestamp", "application_id, ip_address, timestamp"),
                                  ("ix_login_events_app_username_timestamp", "application_id, username, timestamp")):
                if name not in indexes:
                    if not changed: backup = backup_database(path, uri)
                    changed = True
                    connection.execute(f"CREATE INDEX {name} ON login_events({columns})")
        if "notification_channels" not in tables:
            if not changed: backup = backup_database(path, uri)
            changed = True
            connection.execute("CREATE TABLE notification_channels (id INTEGER PRIMARY KEY, organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE, type VARCHAR(20) NOT NULL, target VARCHAR(1000) NOT NULL, secret_encrypted TEXT, min_severity VARCHAR(20) NOT NULL DEFAULT 'medium', enabled BOOLEAN NOT NULL DEFAULT 1)")
            connection.execute("CREATE INDEX ix_notification_channels_organization_id ON notification_channels(organization_id)")
        if "notification_log" not in tables:
            if not changed: backup = backup_database(path, uri)
            changed = True
            connection.execute("CREATE TABLE notification_log (id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE, channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE, status VARCHAR(20) NOT NULL, http_status INTEGER, error_short VARCHAR(160) NOT NULL DEFAULT '', created_at DATETIME NOT NULL)")
            connection.execute("CREATE INDEX ix_notification_log_alert_id ON notification_log(alert_id)")
            connection.execute("CREATE INDEX ix_notification_log_channel_id ON notification_log(channel_id)")
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Foreign key violations found after migration.")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Database integrity check failed after migration.")
        connection.commit()
        return backup if changed else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", nargs="?", type=Path, default=Path(__file__).resolve().parent / "instance" / "authshield.db")
    result = migrate(parser.parse_args().database)
    print(f"Migration completed. Backup: {result}" if result else "Schema is already current.")
