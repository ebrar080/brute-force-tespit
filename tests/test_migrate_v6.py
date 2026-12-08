import sqlite3

from migrate_v6 import migrate


def test_migrate_v6_adds_trusted_and_rule_settings_with_backup(tmp_path):
    database = tmp_path / "old.db"
    connection = sqlite3.connect(database)
    connection.executescript("""
        CREATE TABLE organizations(id INTEGER PRIMARY KEY);
        CREATE TABLE users(id INTEGER PRIMARY KEY, organization_id INTEGER REFERENCES organizations(id));
        CREATE TABLE applications(id INTEGER PRIMARY KEY, organization_id INTEGER REFERENCES organizations(id));
        CREATE TABLE alerts(id INTEGER PRIMARY KEY, organization_id INTEGER REFERENCES organizations(id));
        CREATE TABLE managed_ips(id INTEGER PRIMARY KEY, organization_id INTEGER REFERENCES organizations(id));
        INSERT INTO organizations VALUES (1);
        INSERT INTO managed_ips VALUES (1, 1);
    """)
    connection.commit(); connection.close()

    backup = migrate(database)
    assert backup.exists()
    connection = sqlite3.connect(database)
    assert "trusted" in {row[1] for row in connection.execute("PRAGMA table_info(managed_ips)")}
    assert "organization_rule_settings" in {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert connection.execute("SELECT COUNT(*) FROM managed_ips").fetchone() == (1,)
    assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    connection.close()
