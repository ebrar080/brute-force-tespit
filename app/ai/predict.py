"""Optional prediction interface; an absent/unreadable model disables ML only."""
from functools import lru_cache
import os
from pathlib import Path

from app.ai.features import FEATURE_NAMES, FEATURE_VERSION


def default_model_path():
    configured = os.getenv("AUTHSHIELD_MODEL_PATH")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2] / "instance" / "models" / "brute_force_rf.joblib"


@lru_cache(maxsize=4)
def _load_cached_artifact(path_text, modified_ns):
    if modified_ns is None:
        return None
    try:
        import joblib

        artifact = joblib.load(path_text)
        if tuple(artifact.get("feature_names", ())) != FEATURE_NAMES or artifact.get("feature_version") != FEATURE_VERSION:
            return None
        model = artifact.get("model")
        if model is None or not hasattr(model, "predict_proba"):
            return None
        return artifact
    except Exception:
        # A missing or incompatible optional artifact must not break ingestion.
        return None


def load_model(model_path=None):
    path = Path(model_path or default_model_path()).expanduser().resolve()
    try:
        modified_ns = path.stat().st_mtime_ns
    except OSError:
        modified_ns = None
    artifact = _load_cached_artifact(str(path), modified_ns)
    return artifact.get("model") if artifact else None


def model_metadata(model_path=None):
    """Return non-sensitive training metadata stored with the model artifact."""
    path = Path(model_path or default_model_path()).expanduser().resolve()
    try:
        modified_ns = path.stat().st_mtime_ns
    except OSError:
        modified_ns = None
    artifact = _load_cached_artifact(str(path), modified_ns)
    if artifact is None:
        return None
    return {
        "training_source": artifact.get("training_source", "not_recorded"),
        "training_samples": artifact.get("training_samples"),
        "held_out_samples": artifact.get("held_out_samples"),
        "random_state": artifact.get("random_state"),
        "feature_version": artifact.get("feature_version"),
    }


def model_artifact_is_outdated(model_path=None):
    path = Path(model_path or default_model_path()).expanduser().resolve()
    try:
        import joblib
        artifact = joblib.load(path)
        return tuple(artifact.get("feature_names", ())) != FEATURE_NAMES or artifact.get("feature_version") != FEATURE_VERSION
    except Exception:
        return False


def predict_event_class(features, model_path=None):
    """Return ``normal``/``brute_force`` or None when no usable model exists."""
    model = load_model(model_path)
    if model is None:
        return None
    try:
        row = [[float(features.get(name, 0)) for name in FEATURE_NAMES]]
        return str(model.predict(row)[0])
    except Exception:
        return None


def predict_event(features, model_path=None):
    """Return the predicted class and its class probability, or None.

    Probability is evidence for bounded score adjustment, never a risk score.
    """
    model = load_model(model_path)
    if model is None:
        return None
    try:
        row = [[float(features.get(name, 0)) for name in FEATURE_NAMES]]
        label = str(model.predict(row)[0])
        probabilities = model.predict_proba(row)[0]
        classes = [str(item) for item in model.classes_]
        probability = float(probabilities[classes.index(label)])
        if label not in ("normal", "brute_force"):
            return None
        from app.ai.explain import explain_prediction

        explanation = explain_prediction(features, label, model_path)
        return {"class": label, "probability": probability, "explanation": explanation}
    except Exception:
        return None


def model_is_available(model_path=None):
    return load_model(model_path) is not None
