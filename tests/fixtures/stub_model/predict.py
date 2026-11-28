"""Stub model for contract tests. Standard library only; deterministic.

CLI (docs/MODEL_INTEGRATION_CONTRACT.md):
  predict.py --features X.csv --metadata metadata.csv --output DIR --as-of YYYY-MM-DD --max-reviews N
"""
import argparse
import csv
import json
import os
import sys

CLASSES = ["BENIGN", "SUSPICIOUS"]


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--features", required=True)
    p.add_argument("--metadata", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--as-of", required=True)
    p.add_argument("--max-reviews", type=int, default=20)
    args = p.parse_args(argv)

    with open(args.features, newline="", encoding="utf-8") as fh:
        features = list(csv.DictReader(fh))
    with open(args.metadata, newline="", encoding="utf-8") as fh:
        metadata = list(csv.DictReader(fh))
    if not features or len(features) != len(metadata):
        print("features and metadata must be non-empty and aligned", file=sys.stderr)
        return 2

    os.makedirs(args.output, exist_ok=True)
    with open(os.path.join(args.output, "predictions.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["agent_id", "date", "risk", "predicted_class",
                         "prob_BENIGN", "prob_SUSPICIOUS"])
        for feat, meta in zip(features, metadata):
            events = float(feat["event_count"])
            failed = float(feat["failed_logons"])
            risk = min(1.0, (failed + events / 1000.0) / 10.0)
            label = "SUSPICIOUS" if risk >= 0.5 else "BENIGN"
            writer.writerow([meta["agent_id"], meta["date"], f"{risk:.6f}", label,
                             f"{1 - risk:.6f}", f"{risk:.6f}"])
    summary = {"model_name": "Stub Model", "as_of": args.as_of, "classes": CLASSES,
               "rows": len(features), "max_reviews": args.max_reviews}
    with open(os.path.join(args.output, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
