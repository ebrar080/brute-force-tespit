"""Phase 2 enterprise schema migration. Run once after taking the backup."""
import os
import secrets
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(__file__), "instance", "authshield.db")


def utc_text():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def table_columns(connection, table):
    return {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}


def migrate():
    if not os.path.exists(DB_PATH):
        print("Veritabanı bulunamadı:", DB_PATH)
        return

    connection = sqlite3.connect(DB_PATH)
    connection.execute("PRAGMA foreign_keys=OFF")
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    if "organizations" not in tables:
        connection.execute("CREATE TABLE organizations (id INTEGER PRIMARY KEY, name VARCHAR(160) NOT NULL UNIQUE, created_at DATETIME NOT NULL)")
        connection.execute("CREATE UNIQUE INDEX ix_organizations_name ON organizations(name)")

    if "applications" not in tables:
        connection.execute("""CREATE TABLE applications (
            id INTEGER PRIMARY KEY,
            organization_id INTEGER NOT NULL,
            name VARCHAR(160) NOT NULL,
            domain VARCHAR(255) NOT NULL,
            api_key_hash VARCHAR(64) NOT NULL UNIQUE,
            is_active BOOLEAN NOT NULL,
            created_at DATETIME NOT NULL,
            last_event_at DATETIME,
            FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE
        )""")
        connection.execute("CREATE INDEX ix_applications_organization_id ON applications(organization_id)")
        connection.execute("CREATE INDEX ix_applications_domain ON applications(domain)")
        connection.execute("CREATE INDEX ix_applications_is_active ON applications(is_active)")

    existing_org = connection.execute("SELECT id FROM organizations WHERE name=?", ("Legacy Organization",)).fetchone()
    if existing_org:
        legacy_org_id = existing_org[0]
    else:
        cursor = connection.execute("INSERT INTO organizations(name, created_at) VALUES (?, ?)", ("Legacy Organization", utc_text()))
        legacy_org_id = cursor.lastrowid

    if "users" in tables:
        old_columns = table_columns(connection, "users")
        if not {"organization_id", "full_name", "email"}.issubset(old_columns):
            old_users = connection.execute("SELECT id, username, password_hash, role, created_at FROM users").fetchall()
            connection.execute("ALTER TABLE users RENAME TO users_legacy")
            connection.execute("""CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                organization_id INTEGER NOT NULL,
                full_name VARCHAR(160) NOT NULL,
                username VARCHAR(80) NOT NULL UNIQUE,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(30) NOT NULL,
                created_at DATETIME NOT NULL,
                FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE
            )""")
            connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users(username)")
            connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email ON users(email)")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_users_organization_id ON users(organization_id)")
            for old_id, username, password_hash, role, created_at in old_users:
                safe_email = f"{username.lower()}@legacy.invalid"
                connection.execute("""INSERT INTO users(id, organization_id, full_name, username, email, password_hash, role, created_at)
                                       VALUES (?, ?, ?, ?, ?, ?, 'organization_admin', ?)""",
                                   (old_id, legacy_org_id, username, username, safe_email, password_hash, created_at or utc_text()))
            connection.execute("DROP TABLE users_legacy")

    if "login_events" in tables:
        event_columns = table_columns(connection, "login_events")
        if "application_id" not in event_columns:
            old_events = connection.execute("SELECT id, username, ip_address, timestamp, success FROM login_events").fetchall()
            placeholder_hash = secrets.token_hex(32)
            cursor = connection.execute("""INSERT INTO applications(organization_id, name, domain, api_key_hash, is_active, created_at, last_event_at)
                                           VALUES (?, 'Legacy Application', 'legacy.invalid', ?, 0, ?, NULL)""",
                                       (legacy_org_id, placeholder_hash, utc_text()))
            legacy_app_id = cursor.lastrowid
            connection.execute("ALTER TABLE login_events RENAME TO login_events_legacy")
            connection.execute("""CREATE TABLE login_events (
                id INTEGER PRIMARY KEY,
                application_id INTEGER NOT NULL,
                username VARCHAR(80) NOT NULL,
                ip_address VARCHAR(45) NOT NULL,
                timestamp DATETIME NOT NULL,
                received_at DATETIME NOT NULL,
                success BOOLEAN NOT NULL,
                FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE CASCADE
            )""")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_login_events_application_id ON login_events(application_id)")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_login_events_username ON login_events(username)")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_login_events_ip_address ON login_events(ip_address)")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_login_events_timestamp ON login_events(timestamp)")
            connection.execute("CREATE INDEX IF NOT EXISTS ix_login_events_success ON login_events(success)")
            for event_id, username, ip_address, timestamp, success in old_events:
                connection.execute("""INSERT INTO login_events(id, application_id, username, ip_address, timestamp, received_at, success)
                                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                                   (event_id, legacy_app_id, username, ip_address, timestamp or utc_text(), utc_text(), success))
            connection.execute("DROP TABLE login_events_legacy")

    connection.execute("PRAGMA foreign_keys=ON")
    connection.commit()
    connection.close()
    print("Migration tamamlandı:", DB_PATH)


if __name__ == "__main__":
    migrate()
