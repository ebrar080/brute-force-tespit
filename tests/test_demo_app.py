import csv
import io
import json
import sqlite3

import pytest

from demo_app import server
from demo_app.server import create_app


@pytest.fixture
def demo_setup(tmp_path):
    sent = []

    def sender(endpoint, api_key, username, ip_address, success, event_id, timestamp):
        sent.append({
            "endpoint": endpoint, "api_key": api_key, "username": username,
            "ip_address": ip_address, "success": success,
            "event_id": event_id, "timestamp": timestamp,
        })
        return True, "sent"

    database = tmp_path / "demo-events.sqlite3"
    app = create_app({
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "demo-test-secret",
        "DEMO_USERNAME": "demo-user",
        "DEMO_PASSWORD": "GoodPass123",
        "DEMO_APPLICATION_NAME": "Local Demo",
        "DEMO_EVENTS_DB": str(database),
        "AUTHSHIELD_API_KEY": "placeholder-key",
        "AUTHSHIELD_ENDPOINT": "http://127.0.0.1:5000/api/v1/events/login",
        "EVENT_SENDER": sender,
    })
    # The test app disables CSRF validation, while still rendering the form.
    app.jinja_env.globals.setdefault("csrf_token", lambda: "test-token")
    return app, app.test_client(), database, sent


def _rows(database):
    with sqlite3.connect(database) as connection:
        connection.row_factory = sqlite3.Row
        return [dict(row) for row in connection.execute("SELECT * FROM demo_login_events")]


def test_login_attempts_store_outcomes_without_password(demo_setup):
    _app, client, database, sent = demo_setup
    assert client.post("/login", data={"username": "demo-user", "password": "GoodPass123"}).status_code == 200
    assert client.post("/login", data={"username": "someone", "password": "not-the-password"}).status_code == 200

    rows = _rows(database)
    assert len(rows) == 2
    assert [row["success"] for row in rows] == [1, 0]
    assert {row["attack_label"] for row in rows} == {"normal"}
    assert {row["application"] for row in rows} == {"Local Demo"}
    assert all(row["timestamp_utc"].endswith("Z") for row in rows)
    assert all("password" not in row for row in rows)
    assert all("password" not in item for item in sent)
    assert sent[0]["success"] is True and sent[1]["success"] is False

    with sqlite3.connect(database) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(demo_login_events)")}
    assert "password" not in columns


def test_brute_force_tool_records_bounded_labeled_failed_events(demo_setup):
    _app, client, database, sent = demo_setup
    response = client.post("/tools/brute-force", data={"username": "demo-user", "count": "4"})
    assert response.status_code == 302
    rows = _rows(database)
    assert len(rows) == 4
    assert all(row["success"] == 0 for row in rows)
    assert all(row["attack_label"] == "brute_force" for row in rows)
    assert all(row["source"] == "brute_force_tool" for row in rows)
    assert len(sent) == 4
    assert all(item["success"] is False for item in sent)
    assert all("password" not in item for item in sent)

    assert client.post("/tools/brute-force", data={"username": "demo-user", "count": "21"}).status_code == 400
    assert len(_rows(database)) == 4


def test_csv_exports_event_labels_and_protects_spreadsheet_formulas(demo_setup):
    _app, client, database, _sent = demo_setup
    client.post("/login", data={"username": "=HYPERLINK(\"bad\")", "password": "wrong"})
    response = client.get("/events.csv")
    assert response.status_code == 200
    assert "text/csv" in response.headers["Content-Type"]
    records = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert len(records) == 1
    assert records[0]["username"].startswith("'=")
    assert records[0]["attack_label"] == "normal"
    assert records[0]["timestamp_utc"].endswith("Z")
    assert "password" not in records[0]


def test_non_loopback_client_is_rejected_before_record_or_delivery(demo_setup):
    app, _client, database, sent = demo_setup
    client = app.test_client()
    response = client.post(
        "/login", data={"username": "demo-user", "password": "wrong"},
        environ_overrides={"REMOTE_ADDR": "192.0.2.10"},
    )
    assert response.status_code == 403
    assert _rows(database) == []
    assert sent == []

    wrong_host = app.test_client().post(
        "/login", data={"username": "demo-user", "password": "wrong"},
        base_url="http://external.example",
    )
    assert wrong_host.status_code == 403
    assert _rows(database) == []


def test_external_authshield_endpoint_is_never_sent_to(demo_setup):
    app, _client, database, sent = demo_setup
    app.config["AUTHSHIELD_ENDPOINT"] = "https://example.com/api/v1/events/login"
    response = app.test_client().post(
        "/login", data={"username": "demo-user", "password": "wrong"},
    )
    assert response.status_code == 502
    assert len(_rows(database)) == 1
    assert sent == []


def test_soc_sender_posts_only_expected_event_metadata(monkeypatch):
    captured = {}

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class Opener:
        def open(self, request, timeout):
            captured["url"] = request.full_url
            captured["body"] = json.loads(request.data.decode("utf-8"))
            captured["headers"] = request.headers
            captured["timeout"] = timeout
            return Response()

    monkeypatch.setattr(server, "build_opener", lambda *_args: Opener())
    sent, _message = server._send_event(
        "http://127.0.0.1:5000/api/v1/events/login", "test-key", "demo-user",
        "127.0.0.1", False, "event-1", "2026-01-01T00:00:00Z",
    )
    assert sent is True
    assert captured["body"] == {
        "username": "demo-user", "ip_address": "127.0.0.1",
        "timestamp": "2026-01-01T00:00:00Z", "success": False,
        "event_id": "event-1",
    }
    assert "password" not in captured["body"]
    assert captured["timeout"] == 3
