"""Measure local ingestion throughput using a temporary SQLite database."""
import argparse
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app, db
from app.dashboard.routes import hash_api_key
from app.models import Application, Organization


def benchmark(events=5000):
    with tempfile.TemporaryDirectory(prefix="authshield-benchmark-") as directory:
        database = Path(directory) / "benchmark.db"
        app = create_app({"TESTING": True, "SECRET_KEY": "benchmark-secret-key-at-least-32-characters",
            "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(database).replace("\\", "/"),
            "WTF_CSRF_ENABLED": False})
        with app.app_context():
            org = Organization(name="Benchmark company")
            db.session.add(org); db.session.flush()
            key = "authshield_benchmark_local_key"
            application = Application(organization_id=org.id, name="Benchmark", domain="https://example.invalid",
                api_key_hash=hash_api_key(key), is_active=True)
            db.session.add(application); db.session.commit()
        from app.dashboard import routes
        original_limit = routes.consume_limit
        routes.consume_limit = lambda *args, **kwargs: None
        try:
            client = app.test_client()
            latencies = []
            start = time.perf_counter()
            for index in range(events):
                before = time.perf_counter()
                response = client.post("/api/v1/events/login", headers={"Authorization": "Bearer " + key}, json={
                    "username": f"user-{index % 10}", "ip_address": "192.0.2.1",
                    "timestamp": datetime.now(timezone.utc).isoformat(), "success": index % 12 != 0,
                    "event_id": f"benchmark-{index}"})
                latencies.append(time.perf_counter() - before)
                if response.status_code != 201:
                    raise RuntimeError(f"Ingestion returned HTTP {response.status_code} at event {index}.")
            duration = time.perf_counter() - start
        finally:
            routes.consume_limit = original_limit
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
        latencies.sort()
        p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))]
        return {"events": events, "events_per_second": events / duration, "p95_seconds": p95}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=5000)
    args = parser.parse_args()
    result = benchmark(args.events)
    print("Yerel ölçüm, üretim garantisi değildir.")
    print(f"Olay: {result['events']} | saniyede: {result['events_per_second']:.2f} | p95: {result['p95_seconds'] * 1000:.2f} ms")
