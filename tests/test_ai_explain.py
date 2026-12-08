import sys
from datetime import datetime, timedelta

from app import db
from app.ai.explain import (
    FEATURE_LABELS,
    clear_explainer_cache,
    global_shap_summary,
)
from app.ai.features import FEATURE_NAMES
from app.ai.predict import model_metadata, predict_event
from app.ai.train import train_model
from app.models import Application, LoginEvent, Organization
from test_enterprise import login, register
from test_security_and_migration import event, integrate


def _sample_features():
    return {
        "failed_login_count": 10,
        "success_count": 1,
        "failure_ratio": 10 / 11,
        "attempts_per_minute": 11.0,
        "unique_username_count": 4,
    }


def test_single_prediction_shap_values_reconstruct_the_predicted_probability(tmp_path):
    model_path = train_model(tmp_path / "rf.joblib", samples_per_class=120, random_state=51)
    prediction = predict_event(_sample_features(), model_path)

    assert prediction is not None
    explanation = prediction["explanation"]
    assert explanation["available"] is True
    assert len(explanation["contributions"]) == len(FEATURE_NAMES)
    assert {row["label"] for row in explanation["contributions"]} == set(FEATURE_LABELS.values())
    assert abs(
        explanation["base_value"]
        + sum(row["shap_value"] for row in explanation["contributions"])
        - prediction["probability"]
    ) < 0.02


def test_random_forest_separates_normal_and_brute_force_examples(tmp_path):
    model_path = train_model(tmp_path / "rf.joblib", samples_per_class=160, random_state=97)
    normal = {
        "failed_login_count": 0,
        "success_count": 4,
        "failure_ratio": 0.0,
        "attempts_per_minute": 4.0,
        "unique_username_count": 2,
    }
    brute_force = {
        "failed_login_count": 50,
        "success_count": 0,
        "failure_ratio": 1.0,
        "attempts_per_minute": 60.0,
        "unique_username_count": 10,
    }

    normal_prediction = predict_event(normal, model_path)
    attack_prediction = predict_event(brute_force, model_path)

    assert normal_prediction["class"] == "normal"
    assert attack_prediction["class"] == "brute_force"
    assert normal_prediction["explanation"]["available"] is True
    assert attack_prediction["explanation"]["available"] is True


def test_global_shap_summary_uses_a_separate_labeled_reference_set(tmp_path):
    model_path = train_model(tmp_path / "rf.joblib", samples_per_class=100, random_state=63)

    summary = global_shap_summary(model_path)

    assert summary["available"] is True
    assert summary["sample_count"] == 120
    assert summary["reference_source"] == "separate_labeled_synthetic_reference_set"
    assert len(summary["features"]) == len(FEATURE_NAMES)
    assert all(row["mean_abs_shap"] >= 0 for row in summary["features"])
    metadata = model_metadata(model_path)
    assert metadata["training_source"] == "synthetic_labeled"
    assert metadata["training_samples"] + metadata["held_out_samples"] == 200


def test_prediction_continues_when_shap_is_unavailable(tmp_path, monkeypatch):
    model_path = train_model(tmp_path / "rf.joblib", samples_per_class=100, random_state=79)
    clear_explainer_cache()
    monkeypatch.setitem(sys.modules, "shap", None)

    prediction = predict_event(_sample_features(), model_path)

    assert prediction is not None
    assert prediction["class"] in {"normal", "brute_force"}
    assert prediction["explanation"]["available"] is False
    assert "SHAP" in prediction["explanation"]["message"]
    clear_explainer_cache()


def test_cic_dataset_status_does_not_download_missing_files(tmp_path, monkeypatch):
    from app.ai.explain import cic_ids2017_status

    monkeypatch.setenv("AUTHSHIELD_CICIDS2017_PATH", str(tmp_path / "not-downloaded.csv"))

    status = cic_ids2017_status()

    assert status["available"] is False
    assert status["model_trained"] is False
    assert status["compatible_with_login_features"] is False
    assert "indirme" in status["message"]


def test_ai_page_explains_only_the_latest_event_from_the_current_company(
    app, client, monkeypatch, tmp_path,
):
    model_path = train_model(tmp_path / "rf.joblib", samples_per_class=100, random_state=83)
    monkeypatch.setenv("AUTHSHIELD_MODEL_PATH", str(model_path))
    register(client)
    login(client)
    _, key = integrate(client, "Own application")
    own_time = datetime(2026, 11, 1, 12, 0, 0)
    assert event(
        client, key, username="own-user", success=False,
        timestamp=own_time.isoformat() + "Z", event_id="own-event",
    ).status_code == 201

    with app.app_context():
        own_app = Application.query.filter_by(name="Own application").one()
        foreign_org = Organization(name="Other tenant")
        db.session.add(foreign_org)
        db.session.flush()
        other_app = Application(
            organization_id=foreign_org.id,
            name="Other app",
            domain="https://other.example",
            api_key_hash="f" * 64,
            is_active=True,
        )
        db.session.add(other_app)
        db.session.flush()
        db.session.add(LoginEvent(
            application_id=other_app.id,
            username="foreign-user",
            ip_address="198.51.100.10",
            timestamp=own_time + timedelta(days=1),
            event_id="foreign-event",
            success=False,
        ))
        db.session.commit()
        own_id = own_app.organization_id

    import app.dashboard.routes as routes

    selected_organizations = []
    real_features_for_event = routes.features_for_login_event

    def capture_event_scope(session, login_event):
        selected_organizations.append(login_event.application.organization_id)
        return real_features_for_event(session, login_event)

    monkeypatch.setattr(routes, "features_for_login_event", capture_event_scope)

    response = client.get("/ai-model")

    assert response.status_code == 200
    assert b"xai-fill global" in response.data
    assert response.data.count(b"class=\"xai-row\"") == 2 * len(FEATURE_NAMES)
    assert selected_organizations == [own_id]
