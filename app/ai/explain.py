"""SHAP explanations for the existing login-event Random Forest."""
from functools import lru_cache
import os
from pathlib import Path

from app.ai.features import FEATURE_NAMES
from app.ai.synthetic_data import make_synthetic_dataset


FEATURE_LABELS = {
    "failed_login_count": "Başarısız giriş sayısı",
    "success_count": "Başarılı giriş sayısı",
    "failure_ratio": "Başarısızlık oranı",
    "attempts_per_minute": "Dakikadaki deneme sayısı",
    "unique_username_count": "Farklı kullanıcı adı sayısı",
    "avg_gap_seconds": "Denemeler arası ortalama süre (sn)",
    "failed_last_5min": "Son 5 dakikadaki başarısız girişler",
    "is_new_ip": "Son 24 saatte yeni IP",
    "failure_trend": "Başarısız giriş eğilimi",
}

_BACKGROUND_SEED = 731
_GLOBAL_SEED = 314159
_GLOBAL_SAMPLES_PER_CLASS = 60


def _model_file(model_path=None):
    from app.ai.predict import default_model_path

    return Path(model_path or default_model_path()).expanduser().resolve()


@lru_cache(maxsize=4)
def _cached_explainer(path_text, modified_ns):
    """Cache TreeExplainer by model artifact path/version, not model contents."""
    try:
        import shap
        from app.ai.predict import load_model

        model = load_model(path_text)
        if model is None:
            return None, "Eğitilmiş Random Forest modeli bulunamadı."
        background, _, _ = make_synthetic_dataset(samples_per_class=40, random_state=_BACKGROUND_SEED)
        explainer = shap.TreeExplainer(
            model,
            data=background,
            model_output="probability",
            feature_perturbation="interventional",
            feature_names=list(FEATURE_NAMES),
        )
        return explainer, None
    except ImportError:
        return None, "SHAP kütüphanesi kurulu değil. requirements.txt bağımlılıklarını kurun."
    except Exception as error:
        return None, f"SHAP açıklayıcısı başlatılamadı ({type(error).__name__})."


def _get_explainer(model_path=None):
    path = _model_file(model_path)
    try:
        modified_ns = path.stat().st_mtime_ns
    except OSError:
        modified_ns = None
    return _cached_explainer(str(path), modified_ns)


def clear_explainer_cache():
    """Clear explainer cache, primarily for model replacement and tests."""
    _cached_explainer.cache_clear()


def _class_index(model, label):
    classes = [str(item) for item in model.classes_]
    if label not in classes:
        raise ValueError("Tahmin sınıfı model çıktısında bulunamadı.")
    return classes.index(label)


def _values_for_class(raw_values, class_index, feature_count):
    """Normalize SHAP's list and ndarray forms across supported SHAP releases."""
    import numpy as np

    if isinstance(raw_values, (list, tuple)):
        if class_index >= len(raw_values):
            raise ValueError("SHAP sınıf çıktısı beklenen biçimde değil.")
        values = np.asarray(raw_values[class_index], dtype=float)
    else:
        values = np.asarray(raw_values, dtype=float)
        if values.ndim == 3:
            if values.shape[-1] <= class_index:
                raise ValueError("SHAP sınıf ekseni beklenen biçimde değil.")
            values = values[:, :, class_index]
    if values.ndim == 2:
        if values.shape[0] != 1:
            raise ValueError("Tek olay açıklaması için SHAP birden fazla satır döndürdü.")
        values = values[0]
    if values.ndim != 1 or values.shape[0] != feature_count:
        raise ValueError("SHAP özellik çıktısı beklenen biçimde değil.")
    return values


def _expected_value(explainer, class_index):
    import numpy as np

    expected = np.asarray(explainer.expected_value, dtype=float).reshape(-1)
    if expected.size == 1:
        return float(expected[0])
    if class_index >= expected.size:
        raise ValueError("SHAP başlangıç değeri beklenen biçimde değil.")
    return float(expected[class_index])


def explain_prediction(features, predicted_class, model_path=None):
    """Explain one class probability with actual TreeSHAP values.

    Positive contributions increase the probability of ``predicted_class``;
    negative contributions decrease it. Failures here never cancel prediction.
    """
    try:
        import numpy as np
        from app.ai.predict import load_model

        model = load_model(model_path)
        if model is None:
            return {"available": False, "message": "Eğitilmiş model bulunamadı.", "contributions": []}
        explainer, error = _get_explainer(model_path)
        if explainer is None:
            return {"available": False, "message": error, "contributions": []}

        row = np.asarray([[float(features.get(name, 0)) for name in FEATURE_NAMES]], dtype=float)
        class_index = _class_index(model, predicted_class)
        raw = explainer.shap_values(row, check_additivity=True)
        shap_values = _values_for_class(raw, class_index, len(FEATURE_NAMES))
        base_value = _expected_value(explainer, class_index)
        probability = float(model.predict_proba(row)[0][class_index])
        reconstructed = base_value + float(shap_values.sum())
        if not np.isclose(reconstructed, probability, rtol=0.0, atol=0.02):
            raise ValueError("SHAP katkıları model olasılığıyla tutarlı değil.")

        contributions = [
            {
                "name": name,
                "label": FEATURE_LABELS[name],
                "value": float(features.get(name, 0)),
                "shap_value": float(shap_values[index]),
            }
            for index, name in enumerate(FEATURE_NAMES)
        ]
        contributions.sort(key=lambda item: abs(item["shap_value"]), reverse=True)
        return {
            "available": True,
            "class": predicted_class,
            "base_value": base_value,
            "prediction_probability": probability,
            "reconstructed_probability": reconstructed,
            "contributions": contributions,
            "reference_source": "separate_synthetic_background",
        }
    except ImportError:
        return {"available": False, "message": "SHAP kütüphanesi kurulu değil. requirements.txt bağımlılıklarını kurun.", "contributions": []}
    except Exception as error:
        return {
            "available": False,
            "message": f"Bu tahmin için SHAP açıklaması hesaplanamadı ({type(error).__name__}).",
            "contributions": [],
        }


@lru_cache(maxsize=4)
def _global_summary(path_text, modified_ns):
    """Return global mean-absolute SHAP values on a separate synthetic set."""
    try:
        import numpy as np
        from app.ai.predict import load_model

        model = load_model(path_text)
        if model is None:
            return {"available": False, "message": "Eğitilmiş model bulunamadı.", "features": []}
        explainer, error = _get_explainer(path_text)
        if explainer is None:
            return {"available": False, "message": error, "features": []}

        rows, _, _ = make_synthetic_dataset(
            samples_per_class=_GLOBAL_SAMPLES_PER_CLASS,
            random_state=_GLOBAL_SEED,
        )
        class_index = _class_index(model, "brute_force")
        raw = explainer.shap_values(rows, check_additivity=True)
        values = _values_for_global_class(raw, class_index, len(rows), len(FEATURE_NAMES))
        importance = np.mean(np.abs(values), axis=0)
        average_direction = np.mean(values, axis=0)
        features = [
            {
                "name": name,
                "label": FEATURE_LABELS[name],
                "mean_abs_shap": float(importance[index]),
                "mean_shap": float(average_direction[index]),
            }
            for index, name in enumerate(FEATURE_NAMES)
        ]
        features.sort(key=lambda item: item["mean_abs_shap"], reverse=True)
        return {
            "available": True,
            "class": "brute_force",
            "sample_count": int(len(rows)),
            "features": features,
            "reference_source": "separate_labeled_synthetic_reference_set",
        }
    except ImportError:
        return {"available": False, "message": "SHAP kütüphanesi kurulu değil. requirements.txt bağımlılıklarını kurun.", "features": []}
    except Exception as error:
        return {
            "available": False,
            "message": f"Genel SHAP özeti hesaplanamadı ({type(error).__name__}).",
            "features": [],
        }


def _values_for_global_class(raw_values, class_index, row_count, feature_count):
    import numpy as np

    if isinstance(raw_values, (list, tuple)):
        if class_index >= len(raw_values):
            raise ValueError("SHAP sınıf çıktısı beklenen biçimde değil.")
        values = np.asarray(raw_values[class_index], dtype=float)
    else:
        values = np.asarray(raw_values, dtype=float)
        if values.ndim == 3:
            if values.shape[-1] <= class_index:
                raise ValueError("SHAP sınıf ekseni beklenen biçimde değil.")
            values = values[:, :, class_index]
    if values.shape != (row_count, feature_count):
        raise ValueError("Genel SHAP çıktısı beklenen biçimde değil.")
    return values


def global_shap_summary(model_path=None):
    path = _model_file(model_path)
    try:
        modified_ns = path.stat().st_mtime_ns
    except OSError:
        modified_ns = None
    return _global_summary(str(path), modified_ns)


def cic_ids2017_status():
    """Report local CIC-IDS2017 availability without downloading anything."""
    configured = os.getenv("AUTHSHIELD_CICIDS2017_PATH")
    default_path = Path(__file__).resolve().parents[2] / "instance" / "datasets" / "cic-ids2017"
    path = Path(configured).expanduser() if configured else default_path
    if path.is_file():
        present = path.suffix.lower() in {".csv", ".zip"}
    elif path.is_dir():
        present = any(path.glob("*.csv")) or any(path.glob("*.zip"))
    else:
        present = False
    if present:
        message = (
            "Yerel CIC-IDS2017 dosyası bulundu; ayrı deneysel model henüz eğitilip değerlendirilmedi. "
            "Dosya canlı giriş modeline aktarılmaz."
        )
    else:
        message = "CIC-IDS2017 dosyası bu projede bulunamadı; büyük veri indirmesi yapılmadı."
    return {
        "available": present,
        "message": message,
        "path_label": path.name if configured else "instance/datasets/cic-ids2017",
        "model_trained": False,
        "compatible_with_login_features": False,
    }
