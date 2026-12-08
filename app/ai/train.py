"""Train a Random Forest on labeled synthetic data only."""
import argparse
from pathlib import Path

from app.ai.synthetic_data import make_synthetic_dataset
from app.ai.features import FEATURE_VERSION


def train_model(output_path=None, samples_per_class=800, random_state=42):
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split
        import joblib
    except ImportError as error:
        raise RuntimeError("Install project requirements to train the Random Forest model.") from error

    features, labels, feature_names = make_synthetic_dataset(samples_per_class, random_state)
    train_features, held_out_features, train_labels, _ = train_test_split(
        features, labels, test_size=0.2, random_state=random_state, stratify=labels,
    )
    model = RandomForestClassifier(
        n_estimators=200,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(train_features, train_labels)

    path = Path(output_path) if output_path else Path(__file__).resolve().parents[2] / "instance" / "models" / "brute_force_rf.joblib"
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "model": model,
        "feature_names": feature_names,
        "feature_version": FEATURE_VERSION,
        "training_source": "synthetic_labeled",
        "training_samples": int(len(train_features)),
        "held_out_samples": int(len(held_out_features)),
        "random_state": int(random_state),
    }, path)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--samples-per-class", type=int, default=800)
    parser.add_argument("--seed", type=int, default=42)
    arguments = parser.parse_args()
    model_path = train_model(arguments.output, arguments.samples_per_class, arguments.seed)
    print(f"Trained synthetic model saved to {model_path}")
    try:
        import joblib
        loaded = joblib.load(model_path)
        print("Feature importance (veri kaynağı: sentetik, gerçek veriyle doğrulanmadı):")
        for name, importance in sorted(zip(loaded["feature_names"], loaded["model"].feature_importances_), key=lambda item: item[1], reverse=True):
            print(f"{name}: {importance:.4f}")
    except Exception:
        print("Feature importance could not be displayed.")
