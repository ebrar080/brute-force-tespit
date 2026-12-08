"""Threshold sensitivity analysis over synthetic login-feature samples only."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ai.synthetic_data import make_synthetic_dataset

THRESHOLDS = (3, 5, 8, 10, 15, 20, 25)
COLUMNS = ("eşik", "yanlış_alarm_oranı", "kaçırma_oranı", "tespit_gecikmesi_deneme")


def analyze_thresholds(samples_per_class=600, seed=7301):
    features, labels, names = make_synthetic_dataset(samples_per_class, seed, include_hard_scenarios=True)
    failed_index = names.index("failed_login_count")
    rows = []
    for threshold in THRESHOLDS:
        normal = labels == "normal"
        attacks = labels == "brute_force"
        predictions = features[:, failed_index] >= threshold
        false_alarm = float(predictions[normal].mean())
        missed = float((~predictions[attacks]).mean())
        # Generated attack windows are sequences of failures; threshold crossing is the detection point.
        delay = float(threshold) if predictions[attacks].any() else 0.0
        rows.append(dict(zip(COLUMNS, (threshold, false_alarm, missed, delay))))
    return rows


def render_markdown(rows):
    lines = ["# Eşik duyarlılık analizi", "", "veri kaynağı: sentetik. Bu sonuçlar üretim kalibrasyonunun yerine geçmez.", "",
        "| Eşik | Yanlış alarm oranı | Kaçırma oranı | Tespit gecikmesi (deneme) |", "|---:|---:|---:|---:|"]
    lines.extend(f"| {row['eşik']} | {row['yanlış_alarm_oranı']:.4f} | {row['kaçırma_oranı']:.4f} | {row['tespit_gecikmesi_deneme']:.2f} |" for row in rows)
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples-per-class", type=int, default=600)
    parser.add_argument("--seed", type=int, default=7301)
    parser.add_argument("--output", type=Path, default=Path("docs/threshold_analysis.md"))
    args = parser.parse_args()
    rows = analyze_thresholds(args.samples_per_class, args.seed)
    print("veri kaynağı: sentetik, gerçek veriyle doğrulanmadı")
    print(" | ".join(COLUMNS))
    for row in rows:
        print(" | ".join(str(row[column]) for column in COLUMNS))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_markdown(rows), encoding="utf-8")


if __name__ == "__main__":
    main()
