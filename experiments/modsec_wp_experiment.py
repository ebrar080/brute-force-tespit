"""Prepare/evaluate ModSec-WP login windows without touching the live model.

Only POST /wp-login.php rows are considered. Password form values are never
stored, emitted, or used as features. HTTP 302 rows are treated as unknown.
The XLSX is read with the Python standard library so the experiment does not
require pandas/openpyxl.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import tempfile
import warnings
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs
import xml.etree.ElementTree as ET


FEATURE_NAMES = (
    "failed_login_count",
    "success_count",
    "failure_ratio",
    "attempts_per_minute",
    "unique_username_count",
)
WINDOW_SECONDS = 60
XML_NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
DEFAULT_DATASET = (
    Path(tempfile.gettempdir())
    / "AuthShield-ModSec-WP"
    / "combined_final_dataset_augmented.xlsx"
)


def _column_index(cell_reference):
    letters = re.match(r"[A-Z]+", cell_reference).group(0)
    value = 0
    for letter in letters:
        value = value * 26 + ord(letter) - ord("A") + 1
    return value - 1


def _cell_value(cell, shared_strings):
    cell_type = cell.attrib.get("t")
    if cell_type == "inlineStr":
        return "".join(cell.itertext())
    value = cell.find("m:v", XML_NS)
    if value is None:
        return ""
    if cell_type == "s":
        return shared_strings[int(value.text)]
    return value.text or ""


def _read_shared_strings(archive):
    name = "xl/sharedStrings.xml"
    if name not in archive.namelist():
        return []
    result = []
    with archive.open(name) as stream:
        for _, element in ET.iterparse(stream, events=("end",)):
            if element.tag.endswith("}si"):
                result.append("".join(element.itertext()))
                element.clear()
    return result


def _iter_rows(archive):
    sheet = "xl/worksheets/sheet1.xml"
    if sheet not in archive.namelist():
        raise ValueError("Workbook does not contain xl/worksheets/sheet1.xml")
    strings = _read_shared_strings(archive)
    with archive.open(sheet) as stream:
        for _, row in ET.iterparse(stream, events=("end",)):
            if not row.tag.endswith("}row"):
                continue
            values = {
                _column_index(cell.attrib["r"]): _cell_value(cell, strings)
                for cell in row.findall("m:c", XML_NS)
            }
            row.clear()
            yield values


def _parse_time(value):
    parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def read_login_events(dataset_path):
    """Return normalized, deduplicated login events and source counts.

    Request bodies are parsed only transiently to obtain the `log` username.
    The `pwd` field and all raw request/response bodies are discarded.
    """
    dataset_path = Path(dataset_path)
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset workbook not found: {dataset_path}")

    source_rows = 0
    label_counts = collections.Counter()
    login_candidate_rows = 0
    duplicate_rows = 0
    conflicting_ids = set()
    by_id = {}
    outcome_counts = collections.Counter()

    with zipfile.ZipFile(dataset_path) as archive:
        rows = iter(_iter_rows(archive))
        try:
            header_values = next(rows)
        except StopIteration as error:
            raise ValueError("Workbook has no header row") from error
        headers = [header_values.get(index, "") for index in range(max(header_values) + 1)]
        positions = {name: index for index, name in enumerate(headers)}
        required = {
            "transaction_id", "event_time", "remote_address", "request_host",
            "request_line_method", "request_line_url", "request_body",
            "response_status", "response_body", "label",
        }
        missing = sorted(required - positions.keys())
        if missing:
            raise ValueError(f"Missing workbook columns: {', '.join(missing)}")

        for values in rows:
            source_rows += 1
            get = lambda field: values.get(positions[field], "")
            label = get("label")
            label_counts[label] += 1
            if get("request_line_method") != "POST" or get("request_line_url") != "/wp-login.php":
                continue
            if label not in ("normal", "bruteforce"):
                continue
            login_candidate_rows += 1

            body = get("request_body")
            # Parse only `log`; never retain `pwd`, the raw body, or credentials.
            username = parse_qs(body, keep_blank_values=True).get("log", [""])[0]
            response_body = get("response_body").lower()
            status = get("response_status")
            if "login_error" in response_body:
                success = False
                outcome = "verified_failed"
            elif status == "302":
                success = None
                outcome = "ambiguous_302"
            else:
                success = None
                outcome = "other_unknown"

            transaction_id = get("transaction_id")
            event = {
                "event_id": transaction_id,
                "timestamp": _parse_time(get("event_time")),
                "ip_address": get("remote_address"),
                "application": get("request_host"),
                "username": username,
                "success": success,
                "outcome": outcome,
                "label": label,
            }
            # Compare only normalized, non-secret fields when identifying copies.
            signature = (
                event["timestamp"], event["ip_address"], event["application"],
                event["username"], event["success"], event["outcome"], event["label"],
            )
            previous = by_id.get(transaction_id)
            if previous is None:
                by_id[transaction_id] = (event, signature)
            elif previous[1] == signature:
                duplicate_rows += 1
            else:
                conflicting_ids.add(transaction_id)

    for transaction_id in conflicting_ids:
        by_id.pop(transaction_id, None)
    deduplicated = [item[0] for item in by_id.values()]
    outcome_counts.update(event["outcome"] for event in deduplicated)
    excluded_counts = collections.Counter(
        event["label"] for event in deduplicated if event["success"] is None
    )
    events = [event for event in deduplicated if event["success"] is not None]
    events.sort(key=lambda item: (item["application"], item["ip_address"], item["timestamp"], item["event_id"]))
    counts = {
        "source_rows": source_rows,
        "source_label_counts": dict(label_counts),
        "wp_login_post_normal_or_bruteforce_rows": login_candidate_rows,
        "deduplicated_wp_login_candidates": len(deduplicated),
        "deduplicated_verified_events": len(events),
        "duplicate_rows_removed": duplicate_rows,
        "conflicting_transaction_ids_excluded": len(conflicting_ids),
        "deduplicated_candidate_outcome_counts": dict(outcome_counts),
        "ambiguous_or_unknown_excluded_by_label": dict(excluded_counts),
        "verified_events_by_label": dict(collections.Counter(event["label"] for event in events)),
    }
    return events, counts


def build_windows(events):
    """Build event-time rolling windows matching AuthShield's 60 s schema."""
    grouped = collections.defaultdict(list)
    for event in events:
        grouped[(event["application"], event["ip_address"])].append(event)

    samples = []
    episode_counts = collections.Counter()
    for (application, ip_address), stream in grouped.items():
        stream.sort(key=lambda item: (item["timestamp"], item["event_id"]))
        start = 0
        episode = -1
        previous_time = None
        for current_index, current in enumerate(stream):
            timestamp = current["timestamp"]
            if previous_time is None or (timestamp - previous_time).total_seconds() > WINDOW_SECONDS:
                episode += 1
                start = current_index
            previous_time = timestamp
            episode_counts[(application, ip_address)] = episode + 1
            while start < current_index and (timestamp - stream[start]["timestamp"]).total_seconds() > WINDOW_SECONDS:
                start += 1
            window = stream[start : current_index + 1]
            failed = sum(not event["success"] for event in window)
            successful = sum(event["success"] for event in window)
            attempts = len(window)
            labels = {event["label"] for event in window}
            if "bruteforce" in labels:
                label = "brute_force"
            elif "normal" in labels:
                label = "normal"
            else:
                continue
            samples.append({
                "features": {
                    "failed_login_count": failed,
                    "success_count": successful,
                    "failure_ratio": failed / attempts if attempts else 0.0,
                    "attempts_per_minute": attempts * 60.0 / WINDOW_SECONDS,
                    "unique_username_count": len({event["username"] for event in window}),
                },
                "label": label,
                # An episode ends only after >60 s idle, so rolling windows
                # cannot overlap across groups and leak between train/test.
                "group": f"{application}|{ip_address}|episode-{episode}",
                "timestamp": timestamp.isoformat(timespec="seconds"),
            })
    return samples, episode_counts


def _synthetic_baseline(model_path, random_state=2026, samples_per_class=800):
    """Evaluate the current saved synthetic model on a fresh synthetic holdout.

    The generator mirrors app/ai/synthetic_data.py and never reads production
    LoginEvent rows. The generated test seed is independent from model training.
    """
    try:
        import joblib
        import numpy as np
        import sklearn
        from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
    except ImportError as error:
        return {"status": "unavailable", "reason": str(error)}

    model_path = Path(model_path)
    if not model_path.is_file():
        return {"status": "unavailable", "reason": f"Model artifact not found: {model_path}"}

    random = np.random.default_rng(random_state)
    rows, labels = [], []
    for _ in range(samples_per_class):
        attempts = int(random.integers(1, 13))
        failure_probability = float(random.uniform(0.0, 0.42))
        failed = int(random.binomial(attempts, failure_probability))
        successes = attempts - failed
        usernames = int(random.integers(1, min(attempts, 4) + 1))
        rows.append((failed, successes, failed / attempts, float(attempts), float(usernames)))
        labels.append("normal")
    for _ in range(samples_per_class):
        attempts = int(random.integers(9, 61))
        failure_probability = float(random.uniform(0.68, 1.0))
        failed = int(random.binomial(attempts, failure_probability))
        successes = attempts - failed
        usernames = int(random.integers(1, min(attempts, 20) + 1))
        rows.append((failed, successes, failed / attempts, float(attempts), float(usernames)))
        labels.append("brute_force")

    version_warnings = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        artifact = joblib.load(model_path)
        version_warnings = sorted({str(warning.message) for warning in caught})
    if tuple(artifact.get("feature_names", ())) != FEATURE_NAMES:
        return {"status": "incompatible", "reason": "Saved model feature schema differs from runtime schema."}

    model = artifact["model"]
    truth = np.asarray(labels)
    predicted = model.predict(np.asarray(rows, dtype=float))
    return {
        "status": "evaluated",
        "training_source": artifact.get("training_source", "not_recorded"),
        "test_generator": "app/ai/synthetic_data.py logic, independent seed",
        "test_seed": random_state,
        "test_samples": len(labels),
        "test_class_counts": dict(collections.Counter(labels)),
        "evaluation_sklearn_version": sklearn.__version__,
        "accuracy": float(accuracy_score(truth, predicted)),
        "precision_brute_force": float(precision_score(truth, predicted, pos_label="brute_force", zero_division=0)),
        "recall_brute_force": float(recall_score(truth, predicted, pos_label="brute_force", zero_division=0)),
        "f1_brute_force": float(f1_score(truth, predicted, pos_label="brute_force", zero_division=0)),
        "confusion_matrix_labels_normal_brute_force": confusion_matrix(
            truth, predicted, labels=["normal", "brute_force"],
        ).tolist(),
        "sklearn_version_warnings": version_warnings,
    }


def train_if_evaluable(samples, output_path, random_state=42):
    """Train only when a leakage-safe grouped binary split actually exists."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
    from sklearn.model_selection import GroupShuffleSplit
    import joblib
    import numpy as np

    labels = [sample["label"] for sample in samples]
    classes = set(labels)
    if classes != {"normal", "brute_force"}:
        return {"status": "not_trained", "reason": "Only one verified window class remains; no binary model was fit."}

    feature_matrix = np.asarray([
        [sample["features"][name] for name in FEATURE_NAMES] for sample in samples
    ], dtype=float)
    target = np.asarray(labels)
    groups = np.asarray([sample["group"] for sample in samples])
    splitter = GroupShuffleSplit(n_splits=100, test_size=0.25, random_state=random_state)
    split = None
    for train_indices, test_indices in splitter.split(feature_matrix, target, groups):
        if set(target[train_indices]) == classes and set(target[test_indices]) == classes:
            split = train_indices, test_indices
            break
    if split is None:
        return {"status": "not_trained", "reason": "No group-based split retained both classes in train and test."}

    train_indices, test_indices = split
    model = RandomForestClassifier(
        n_estimators=200,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(feature_matrix[train_indices], target[train_indices])
    predicted = model.predict(feature_matrix[test_indices])
    output_path = Path(output_path).expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "model": model,
        "feature_names": FEATURE_NAMES,
        "training_source": "modsec_wp_v2_verified_wp_login_windows",
        "dataset": "Zenodo 21872151, combined_final_dataset_augmented.xlsx",
        "training_samples": int(len(train_indices)),
        "held_out_samples": int(len(test_indices)),
        "random_state": int(random_state),
    }, output_path)
    return {
        "status": "trained",
        "model_path": str(output_path),
        "training_samples": int(len(train_indices)),
        "test_samples": int(len(test_indices)),
        "train_class_counts": dict(collections.Counter(target[train_indices])),
        "test_class_counts": dict(collections.Counter(target[test_indices])),
        "accuracy": float(accuracy_score(target[test_indices], predicted)),
        "precision_brute_force": float(precision_score(target[test_indices], predicted, pos_label="brute_force", zero_division=0)),
        "recall_brute_force": float(recall_score(target[test_indices], predicted, pos_label="brute_force", zero_division=0)),
        "f1_brute_force": float(f1_score(target[test_indices], predicted, pos_label="brute_force", zero_division=0)),
        "confusion_matrix_labels_normal_brute_force": confusion_matrix(
            target[test_indices], predicted, labels=["normal", "brute_force"],
        ).tolist(),
    }


def run(dataset_path, live_model_path, output_model_path, report_path=None):
    events, source_counts = read_login_events(dataset_path)
    samples, episode_counts = build_windows(events)
    class_counts = collections.Counter(sample["label"] for sample in samples)
    feature_summary = {}
    for name in FEATURE_NAMES:
        values = [sample["features"][name] for sample in samples]
        feature_summary[name] = {
            "min": min(values) if values else None,
            "max": max(values) if values else None,
            "distinct_values": len(set(values)),
        }

    report = {
        "dataset": "WordPress Web Attack Audit Log Dataset (ModSec-WP), Zenodo 21872151, V2",
        "dataset_path": str(Path(dataset_path).resolve()),
        "filter": "POST /wp-login.php; XML-RPC excluded",
        "outcome_policy": "login_error => verified failure; HTTP 302 and all other unknown outcomes excluded",
        "source_counts": source_counts,
        "verified_window_samples": len(samples),
        "window_class_counts": dict(class_counts),
        "source_ip_count": len({event["ip_address"] for event in events}),
        "application_count": len({event["application"] for event in events}),
        "feature_schema": list(FEATURE_NAMES),
        "feature_summary": feature_summary,
        "episode_group_count_by_source": {
            f"{key[0]}|{key[1]}": count for key, count in episode_counts.items()
        },
        "synthetic_model_baseline": _synthetic_baseline(live_model_path),
        "modsec_wp_model": train_if_evaluable(
            samples, output_model_path,
        ),
    }
    if report_path:
        report_path = Path(report_path).expanduser().resolve()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--live-model", type=Path, default=Path("instance/models/brute_force_rf.joblib"))
    parser.add_argument(
        "--output-model", type=Path,
        default=Path("instance/experiments/modsec_wp_rf_experimental.joblib"),
    )
    parser.add_argument("--report", type=Path, default=None)
    args = parser.parse_args()
    run(args.dataset, args.live_model, args.output_model, args.report)
