"""Evaluate a trained model on a separate labeled synthetic dataset."""
import argparse
from pathlib import Path

from app.ai.predict import load_model
from app.ai.synthetic_data import make_synthetic_dataset


def evaluate_model(model_path=None, samples_per_class=300, random_state=2026):
    try:
        from sklearn.metrics import accuracy_score, confusion_matrix, precision_score, recall_score, f1_score
    except ImportError as error:
        raise RuntimeError("Install project requirements to evaluate the Random Forest model.") from error

    model = load_model(model_path)
    if model is None:
        raise FileNotFoundError("No trained, compatible Random Forest model was found.")

    features, labels, _ = make_synthetic_dataset(samples_per_class, random_state)
    predicted = model.predict(features)
    return {
        "accuracy": float(accuracy_score(labels, predicted)),
        "precision": float(precision_score(labels, predicted, pos_label="brute_force", zero_division=0)),
        "recall": float(recall_score(labels, predicted, pos_label="brute_force", zero_division=0)),
        "f1": float(f1_score(labels, predicted, pos_label="brute_force", zero_division=0)),
        "confusion_matrix": confusion_matrix(labels, predicted, labels=["normal", "brute_force"]).tolist(),
        "labels": ["normal", "brute_force"],
        "evaluation_source": "separate_labeled_synthetic_dataset",
        "samples": int(len(labels)),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=None)
    parser.add_argument("--samples-per-class", type=int, default=300)
    parser.add_argument("--seed", type=int, default=2026)
    arguments = parser.parse_args()
    results = evaluate_model(arguments.model, arguments.samples_per_class, arguments.seed)
    for key, value in results.items():
        print(f"{key}: {value}")
