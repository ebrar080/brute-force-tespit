"""Evaluate a trained model on a separate labeled synthetic dataset."""
import argparse
from pathlib import Path

from app.ai.predict import load_model
from app.ai.synthetic_data import make_synthetic_dataset


def evaluate_model(model_path=None, samples_per_class=300, random_state=2026, scenario="standard"):
    try:
        from sklearn.metrics import accuracy_score, confusion_matrix, precision_score, recall_score, f1_score, make_scorer
        from sklearn.model_selection import StratifiedKFold, cross_val_score
    except ImportError as error:
        raise RuntimeError("Install project requirements to evaluate the Random Forest model.") from error

    model = load_model(model_path)
    if model is None:
        raise FileNotFoundError("No trained, compatible Random Forest model was found.")

    features, labels, _ = make_synthetic_dataset(samples_per_class, random_state,
        include_hard_scenarios=(scenario == "hard"))
    predicted = model.predict(features)
    baseline = (features[:, 0] >= 10).astype(str)
    baseline = ["brute_force" if value else "normal" for value in baseline]
    synthetic_train, synthetic_labels, _ = make_synthetic_dataset(samples_per_class, random_state + 1)
    cv_scores = cross_val_score(model, synthetic_train, synthetic_labels,
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state),
        scoring=make_scorer(f1_score, pos_label="brute_force", zero_division=0))
    def metrics(actual, guess):
        return {"accuracy": float(accuracy_score(actual, guess)),
            "precision": float(precision_score(actual, guess, pos_label="brute_force", zero_division=0)),
            "recall": float(recall_score(actual, guess, pos_label="brute_force", zero_division=0)),
            "f1": float(f1_score(actual, guess, pos_label="brute_force", zero_division=0))}
    model_metrics, baseline_metrics = metrics(labels, predicted), metrics(labels, baseline)
    standard_result = None
    if scenario == "hard":
        standard_features, standard_labels, _ = make_synthetic_dataset(samples_per_class, random_state)
        standard_result = metrics(standard_labels, model.predict(standard_features))
    return {
        "accuracy": float(accuracy_score(labels, predicted)),
        "precision": float(precision_score(labels, predicted, pos_label="brute_force", zero_division=0)),
        "recall": float(recall_score(labels, predicted, pos_label="brute_force", zero_division=0)),
        "f1": float(f1_score(labels, predicted, pos_label="brute_force", zero_division=0)),
        "confusion_matrix": confusion_matrix(labels, predicted, labels=["normal", "brute_force"]).tolist(),
        "labels": ["normal", "brute_force"],
        "evaluation_source": "separate_labeled_synthetic_dataset",
        "samples": int(len(labels)),
        "baseline": baseline_metrics,
        "baseline_warning": model_metrics["f1"] <= baseline_metrics["f1"] or abs(model_metrics["f1"] - baseline_metrics["f1"]) < 0.02,
        "cross_validation_f1_mean": float(cv_scores.mean()),
        "cross_validation_f1_std": float(cv_scores.std()),
        "scenario": scenario,
        "standard_scenario_metrics": standard_result,
        "scenario_metrics": model_metrics,
        "data_source_label": "veri kaynağı: sentetik, gerçek veriyle doğrulanmadı",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=None)
    parser.add_argument("--samples-per-class", type=int, default=300)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--scenario", choices=("standard", "hard"), default="standard")
    arguments = parser.parse_args()
    results = evaluate_model(arguments.model, arguments.samples_per_class, arguments.seed, arguments.scenario)
    print("veri kaynağı: sentetik, gerçek veriyle doğrulanmadı")
    print("Aynı sentetik test kümesinde model / başarısız giriş >= 10 baseline")
    print("Metrik | Model | Baseline")
    for key in ("accuracy", "precision", "recall", "f1"):
        print(f"{key} | {results[key]:.4f} | {results['baseline'][key]:.4f}")
    print("veri kaynağı: sentetik, gerçek veriyle doğrulanmadı — confusion matrix")
    print(results["confusion_matrix"])
    print(f"5-fold F1: {results['cross_validation_f1_mean']:.4f} +/- {results['cross_validation_f1_std']:.4f}")
    if results["baseline_warning"]:
        print("UYARI: model baseline'ı geçemedi veya F1 farkı %2'den az.")
    if results["scenario"] == "hard":
        print("veri kaynağı: sentetik, gerçek veriyle doğrulanmadı — standart senaryo:", results["standard_scenario_metrics"])
        print("veri kaynağı: sentetik, gerçek veriyle doğrulanmadı — zor senaryo:", results["scenario_metrics"])
