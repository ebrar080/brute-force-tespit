"""Deterministic, explicitly labeled synthetic training/evaluation examples."""
import numpy as np

from app.ai.features import FEATURE_NAMES


NORMAL = "normal"
BRUTE_FORCE = "brute_force"


def make_synthetic_dataset(samples_per_class=600, random_state=42):
    """Return synthetic X/y arrays; no production LoginEvent rows are read."""
    if samples_per_class < 1:
        raise ValueError("samples_per_class must be positive")

    random = np.random.default_rng(random_state)
    feature_rows = []
    labels = []

    for _ in range(samples_per_class):
        attempts = int(random.integers(1, 13))
        failure_probability = float(random.uniform(0.0, 0.42))
        failed = int(random.binomial(attempts, failure_probability))
        successes = attempts - failed
        usernames = int(random.integers(1, min(attempts, 4) + 1))
        feature_rows.append((
            failed, successes, failed / attempts, float(attempts), float(usernames),
        ))
        labels.append(NORMAL)

    for _ in range(samples_per_class):
        attempts = int(random.integers(9, 61))
        failure_probability = float(random.uniform(0.68, 1.0))
        failed = int(random.binomial(attempts, failure_probability))
        successes = attempts - failed
        usernames = int(random.integers(1, min(attempts, 20) + 1))
        feature_rows.append((
            failed, successes, failed / attempts, float(attempts), float(usernames),
        ))
        labels.append(BRUTE_FORCE)

    return np.asarray(feature_rows, dtype=float), np.asarray(labels, dtype=str), FEATURE_NAMES
