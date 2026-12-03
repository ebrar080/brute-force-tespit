"""Back up and add explainable alert risk fields and company-scoped IP records."""
import argparse
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def backup_database(path, uri):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.backup-v5-{stamp}")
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
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"organizations", "users", "applications", "alerts"} <= tables:
            raise RuntimeError("A migrated AuthShield database with alerts is required.")
        alert_columns = {row[1] for row in connection.execute("PRAGMA table_info(alerts)")}
        if "risk_score" not in alert_columns:
            backup = backup_database(path, uri)
            connection.execute("ALTER TABLE alerts ADD COLUMN risk_score INTEGER NOT NULL DEFAULT 0")
            connection.execute("UPDATE alerts SET risk_score = CASE severity WHEN 'critical' THEN 90 WHEN 'high' THEN 70 WHEN 'medium' THEN 45 ELSE 20 END")
        else:
            backup = None
        if "ml_probability" not in alert_columns:
            if backup is None:
                backup = backup_database(path, uri)
            connection.execute("ALTER TABLE alerts ADD COLUMN ml_probability FLOAT")
        if "ix_alerts_organization_status_risk" not in {
            row[1] for row in connection.execute("PRAGMA index_list(alerts)")
        }:
            if backup is None:
                backup = backup_database(path, uri)
            connection.execute("CREATE INDEX ix_alerts_organization_status_risk ON alerts(organization_id, status, risk_score)")
        if "managed_ips" not in tables:
            if backup is None:
                backup = backup_database(path, uri)
            connection.execute(
                "CREATE TABLE managed_ips ("
                "id INTEGER PRIMARY KEY,"
                "organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,"
                "ip_address VARCHAR(45) NOT NULL, action VARCHAR(20) NOT NULL DEFAULT 'watch',"
                "reason VARCHAR(500) NOT NULL DEFAULT '', is_active BOOLEAN NOT NULL DEFAULT 1,"
                "created_by INTEGER REFERENCES users(id) ON DELETE SET NULL, created_at DATETIME NOT NULL,"
                "CONSTRAINT uq_managed_ips_org_ip UNIQUE(organization_id, ip_address))"
            )
            connection.execute("CREATE INDEX ix_managed_ips_org_active ON managed_ips(organization_id, is_active)")
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Foreign key violations found after migration.")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Database integrity check failed after migration.")
        connection.commit()
        return backup


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", nargs="?", type=Path, default=Path(__file__).resolve().parent / "instance" / "authshield.db")
    result = migrate(parser.parse_args().database)
    print(f"Migration completed. Backup: {result}" if result else "Schema is already current.")
