"""Back up and add the AuthShield Phase 3 alerts table to a Phase 2 database."""
import argparse
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


ALERT_COLUMNS = {
    "id", "organization_id", "application_id", "rule_key", "title", "description",
    "severity", "status", "source_ip", "username", "first_event_at", "last_event_at",
    "event_count", "created_at", "updated_at",
}
ALERT_INDEXES = {
    "ix_alerts_organization_status_created",
    "ix_alerts_application_id",
    "ix_alerts_rule_key",
    "ix_alerts_source_ip",
}


def table_exists(connection, name):
    return connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def backup_database(path, uri):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.backup-v4-{stamp}")
    descriptor = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    try:
        with closing(sqlite3.connect(uri + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(backup)) as target:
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
        required_tables = {"organizations", "applications", "login_events", "rate_limits"}
        existing_tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not required_tables <= existing_tables:
            raise RuntimeError("A Phase 2 AuthShield database is required before this migration.")
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Foreign key violations must be resolved before migration.")

        if table_exists(connection, "alerts"):
            columns = {row[1] for row in connection.execute("PRAGMA table_info(alerts)")}
            indexes = {row[1] for row in connection.execute("PRAGMA index_list(alerts)")}
            if not ALERT_COLUMNS <= columns or not ALERT_INDEXES <= indexes:
                raise RuntimeError("An existing alerts table does not match the expected schema.")
            connection.commit()
            return None

        backup = backup_database(path, uri)
        connection.execute(
            "CREATE TABLE alerts ("
            "id INTEGER PRIMARY KEY,"
            "organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,"
            "application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,"
            "rule_key VARCHAR(80) NOT NULL,"
            "title VARCHAR(160) NOT NULL,"
            "description TEXT NOT NULL DEFAULT '',"
            "severity VARCHAR(20) NOT NULL DEFAULT 'medium',"
            "status VARCHAR(20) NOT NULL DEFAULT 'open',"
            "source_ip VARCHAR(45),"
            "username VARCHAR(80),"
            "first_event_at DATETIME NOT NULL,"
            "last_event_at DATETIME NOT NULL,"
            "event_count INTEGER NOT NULL DEFAULT 1,"
            "created_at DATETIME NOT NULL,"
            "updated_at DATETIME NOT NULL"
            ")"
        )
        connection.execute(
            "CREATE INDEX ix_alerts_organization_status_created "
            "ON alerts(organization_id, status, created_at)"
        )
        connection.execute("CREATE INDEX ix_alerts_application_id ON alerts(application_id)")
        connection.execute("CREATE INDEX ix_alerts_rule_key ON alerts(rule_key)")
        connection.execute("CREATE INDEX ix_alerts_source_ip ON alerts(source_ip)")

        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Database foreign key check failed after migration.")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Database integrity check failed after migration.")
        connection.commit()
        return backup


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "database", nargs="?", type=Path,
        default=Path(__file__).resolve().parent / "instance" / "authshield.db",
    )
    backup_path = migrate(parser.parse_args().database)
    print(f"Migration completed. Backup: {backup_path}" if backup_path else "Schema is already current.")
