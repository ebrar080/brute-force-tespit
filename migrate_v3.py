"""Back up and upgrade an existing AuthShield Phase 2 SQLite database."""
import argparse
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def migrate(path):
    path = Path(path).resolve()
    uri = path.as_uri()
    with closing(sqlite3.connect(uri + "?mode=rw", uri=True)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(login_events)")}
        if not {"id", "application_id", "received_at"} <= columns:
            raise RuntimeError("Phase 2 schema is required before this migration.")
        index = "ux_login_events_application_event_id"
        indexes = {row[1]: row[2] for row in connection.execute("PRAGMA index_list(login_events)")}
        rate_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rate_limits'"
        ).fetchone()
        if "event_id" in columns and indexes.get(index) == 1 and rate_table:
            return None
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Foreign key violations must be resolved before migration.")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = path.with_name(f"{path.name}.backup-v3-{stamp}")
        descriptor = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        with closing(sqlite3.connect(uri + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(backup)) as target:
                source.backup(target)
                if target.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise RuntimeError("Database backup failed its integrity check.")

        if "event_id" not in columns:
            connection.execute("ALTER TABLE login_events ADD COLUMN event_id VARCHAR(128)")
        connection.execute(
            f"CREATE UNIQUE INDEX IF NOT EXISTS {index} ON login_events(application_id, event_id)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS rate_limits ("
            "key VARCHAR(64) NOT NULL PRIMARY KEY, expires INTEGER NOT NULL, count INTEGER NOT NULL)"
        )
        connection.execute("CREATE INDEX IF NOT EXISTS ix_rate_limits_expires ON rate_limits(expires)")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Database failed integrity check after migration.")
        connection.commit()
        return backup


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", nargs="?", type=Path,
                        default=Path(__file__).resolve().parent / "instance" / "authshield.db")
    backup = migrate(parser.parse_args().database)
    print(f"Geçiş tamamlandı. Yedek {backup}" if backup else "Şema zaten güncel.")
