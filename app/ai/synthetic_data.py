"""Deterministic, explicitly labeled synthetic training/evaluation examples."""
import numpy as np

from app.ai.features import FEATURE_NAMES


NORMAL = "normal"
BRUTE_FORCE = "brute_force"


def make_synthetic_dataset(samples_per_class=600, random_state=42, include_hard_scenarios=False, label_noise=0.0):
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
            failed, successes, failed / attempts, float(random.uniform(1, max(2, attempts * 1.5))), float(usernames),
            float(random.uniform(1, 90)), float(failed), float(random.integers(0, 2)), float(random.integers(-2, 3)),
        ))
        labels.append(NORMAL)

    for _ in range(samples_per_class):
        attempts = int(random.integers(9, 61))
        failure_probability = float(random.uniform(0.68, 1.0))
        failed = int(random.binomial(attempts, failure_probability))
        successes = attempts - failed
        usernames = int(random.integers(1, min(attempts, 20) + 1))
        feature_rows.append((
            failed, successes, failed / attempts, float(random.uniform(max(8, attempts * 0.5), max(10, attempts * 2.0))), float(usernames),
            float(random.uniform(0.1, 30)), float(failed), float(random.integers(0, 2)), float(random.integers(0, 8)),
        ))
        labels.append(BRUTE_FORCE)

    if include_hard_scenarios:
        # Hard negatives: office NAT, forgetful users, and morning login bursts.
        hard_samples = max(1, samples_per_class // 3)
        for kind in range(3):
            for _ in range(hard_samples):
                attempts = 7 if kind == 1 else int(random.integers(12, 40))
                failed = int(random.integers(1, 7)) if kind != 1 else 6
                feature_rows.append((failed, attempts - failed, failed / attempts, float(random.uniform(2, 10)),
                    float(random.integers(5, 20) if kind == 0 else 1), float(random.uniform(1, 40)),
                    float(failed), 0.0, float(random.integers(-2, 3))))
                labels.append(NORMAL)
        # Hard positives: slow, distributed, and password-spray behavior.
        for kind in range(3):
            for _ in range(hard_samples):
                attempts = 8 if kind == 0 else (int(random.integers(5, 10)) if kind == 1 else int(random.integers(20, 50)))
                feature_rows.append((attempts, 0, 1.0, 8.0 if kind == 0 else float(random.uniform(10, 40)),
                    float(random.integers(2, 6) if kind == 1 else random.integers(8, 20)),
                    float(random.uniform(10, 120)), float(attempts), 1.0, float(random.integers(1, 10))))
                labels.append(BRUTE_FORCE)
    if not 0 <= label_noise <= 0.1:
        raise ValueError("label_noise must be between 0 and 0.1")
    if label_noise:
        for index in random.choice(len(labels), size=max(1, int(len(labels) * label_noise)), replace=False):
            labels[index] = BRUTE_FORCE if labels[index] == NORMAL else NORMAL
    return np.asarray(feature_rows, dtype=float), np.asarray(labels, dtype=str), FEATURE_NAMES
