from datetime import datetime, timedelta
from types import SimpleNamespace

from app import db
from app.ai.evaluate import evaluate_model
from app.ai.features import FEATURE_NAMES, features_for_login_event, features_from_events
from app.ai.predict import predict_event_class
from app.ai.synthetic_data import BRUTE_FORCE, NORMAL, make_synthetic_dataset
from app.ai.train import train_model
from app.models import Alert, Application, LoginEvent, Organization
from test_enterprise import login, register
from test_security_and_migration import event, integrate


def test_feature_extraction_counts_failures_successes_rate_and_usernames():
    events = [
        SimpleNamespace(success=False, username="alice"),
        SimpleNamespace(success=False, username="bob"),
        SimpleNamespace(success=True, username="alice"),
    ]

    features = features_from_events(events)

    assert tuple(features) == FEATURE_NAMES
    assert features["failed_login_count"] == 2
    assert features["success_count"] == 1
    assert features["failure_ratio"] == 2 / 3
    assert features["attempts_per_minute"] == 3
    assert features["unique_username_count"] == 2


def test_database_feature_window_is_scoped_to_app_ip_and_one_minute(app):
    with app.app_context():
        organization = Organization(name="Feature company")
        db.session.add(organization)
        db.session.flush()
        first_app = Application(
            organization_id=organization.id, name="First", domain="https://first.example",
            api_key_hash="a" * 64, is_active=True,
        )
        second_app = Application(
            organization_id=organization.id, name="Second", domain="https://second.example",
            api_key_hash="b" * 64, is_active=True,
        )
        db.session.add_all([first_app, second_app])
        db.session.flush()
        end = datetime(2026, 11, 28, 12, 1)
        records = [
            LoginEvent(application_id=first_app.id, username="alice", ip_address="192.0.2.1", timestamp=end - timedelta(seconds=50), success=False),
            LoginEvent(application_id=first_app.id, username="bob", ip_address="192.0.2.1", timestamp=end - timedelta(seconds=20), success=True),
            LoginEvent(application_id=first_app.id, username="carol", ip_address="192.0.2.2", timestamp=end - timedelta(seconds=10), success=False),
            LoginEvent(application_id=second_app.id, username="dave", ip_address="192.0.2.1", timestamp=end - timedelta(seconds=10), success=False),
            LoginEvent(application_id=first_app.id, username="old", ip_address="192.0.2.1", timestamp=end - timedelta(seconds=61), success=False),
        ]
        db.session.add_all(records)
        target = LoginEvent(
            application_id=first_app.id, username="eve", ip_address="192.0.2.1",
            timestamp=end, success=False,
        )
        db.session.add(target)
        db.session.flush()

        features = features_for_login_event(db.session, target)

    assert features["failed_login_count"] == 2
    assert features["success_count"] == 1
    assert features["attempts_per_minute"] == 3.6
    assert features["unique_username_count"] == 3


def test_synthetic_dataset_has_separate_explicit_labels_and_expected_features():
    features, labels, names = make_synthetic_dataset(samples_per_class=20, random_state=7)

    assert features.shape == (40, len(FEATURE_NAMES))
    assert tuple(names) == FEATURE_NAMES
    assert set(labels) == {NORMAL, BRUTE_FORCE}
    assert (labels == NORMAL).sum() == 20
    assert (labels == BRUTE_FORCE).sum() == 20


def test_prediction_is_optional_when_model_has_not_been_trained(tmp_path):
    sample = {name: 0 for name in FEATURE_NAMES}

    assert predict_event_class(sample, tmp_path / "not-trained.joblib") is None


def test_random_forest_training_and_separate_synthetic_evaluation(tmp_path):
    model_path = tmp_path / "brute_force_rf.joblib"
    train_model(model_path, samples_per_class=120, random_state=19)

    results = evaluate_model(model_path, samples_per_class=80, random_state=91)

    assert set(("accuracy", "precision", "recall", "f1", "confusion_matrix")) <= results.keys()
    assert 0 <= results["accuracy"] <= 1
    assert 0 <= results["precision"] <= 1
    assert 0 <= results["recall"] <= 1
    assert 0 <= results["f1"] <= 1
    assert len(results["confusion_matrix"]) == 2
    assert results["samples"] == 160
    assert results["evaluation_source"] == "separate_labeled_synthetic_dataset"


def test_event_ingestion_keeps_working_when_model_artifact_is_missing(client, app, monkeypatch, tmp_path):
    monkeypatch.setenv("AUTHSHIELD_MODEL_PATH", str(tmp_path / "missing-model.joblib"))
    register(client)
    login(client)
    _, api_key = integrate(client, "No model app")

    response = event(client, api_key, success=False, event_id="without-model")

    assert response.status_code == 201
    with app.app_context():
        assert LoginEvent.query.count() == 1
        assert Alert.query.filter_by(rule_key="ml_random_forest").count() == 0
