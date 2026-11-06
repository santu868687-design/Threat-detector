"""Measure and optionally publish a complementary URL classifier from a labeled CSV."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import numpy as np
from sklearn.model_selection import GroupShuffleSplit

from app.detection import Detector, validate_url
from app.features import FEATURE_SCHEMA_VERSION, model_url_text
from app.model_types import OnlineURLClassifier
from ml.train import group_key_url

ROOT = Path(__file__).resolve().parents[1]
LABELS = ("benign", "defacement", "phishing", "malware")
SEED = 71


def load_data(path):
    entries = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            raw, label = row["url"].strip(), row["type"].strip().lower()
            if label not in LABELS or len(raw) > 4096:
                continue
            try:
                value = validate_url(raw)
                key = model_url_text(value)
            except ValueError:
                continue
            if key not in entries:
                entries[key] = (value, label)
            elif entries[key] and entries[key][1] != label:
                entries[key] = None
    return np.asarray([item for item in entries.values() if item], dtype=object).T


def sample(indices, maximum, rng):
    return rng.choice(indices, min(len(indices), maximum), replace=False)


def summarize(labels, prediction):
    positives = labels != "benign"
    return {
        "samples": len(labels),
        "accuracy": float(np.mean(prediction == positives)),
        "precision": float(positives[prediction].mean()) if prediction.any() else 0,
        "recall": float(prediction[positives].mean()),
        "false_positive_rate": float(prediction[~positives].mean()),
        "per_class": {
            name: {
                "count": int((labels == name).sum()),
                "warnings": int(prediction[labels == name].sum()),
            }
            for name in LABELS
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--urlhaus-sample", type=Path)
    args = parser.parse_args()
    urls, labels = load_data(args.dataset)
    groups = np.asarray([group_key_url(value) for value in urls], dtype=object)
    dev, test = next(
        GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED).split(
            urls, labels, groups
        )
    )
    tr, va = next(
        GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED + 1).split(
            urls[dev], labels[dev], groups[dev]
        )
    )
    rng = np.random.default_rng(SEED)
    train = sample(dev[tr], 140_000, rng)
    val = sample(dev[va], 30_000, rng)
    test = sample(test, 35_000, rng)
    print("train/validation/test", len(train), len(val), len(test), flush=True)
    learner = OnlineURLClassifier(
        n_features=2**18, epochs=2, random_state=SEED, verbose=True
    )
    learner.fit(urls[train].tolist(), (labels[train] != "benign").astype(int))
    baseline, pointer = Detector(ROOT).model("url")
    base_val = (
        baseline.predict_proba(urls[val].tolist())[:, 1] >= pointer["threshold"] * 0.6
    )
    auxiliary_val = learner.predict_proba(urls[val].tolist())[:, 1]
    benign = labels[val] == "benign"
    max_fpr = base_val[benign].mean() + 0.02
    best = (0.0, 1.0)
    for cutoff in np.linspace(0.35, 0.995, 130):
        merged = base_val | (auxiliary_val >= cutoff)
        if merged[benign].mean() <= max_fpr:
            recall = float(merged[~benign].mean())
            best = max(best, (recall, float(cutoff)))
    threshold = best[1]
    inputs = urls[test].tolist()
    old = baseline.predict_proba(inputs)[:, 1] >= pointer["threshold"] * 0.6
    new = old | (learner.predict_proba(inputs)[:, 1] >= threshold)
    report = {
        "corpus_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
        "baseline_version": pointer["version"],
        "group_seed": SEED,
        "train_rows": len(train),
        "validation_rows": len(val),
        "test_rows": len(test),
        "domain_groups_overlap": len(set(groups[train]) & set(groups[test])),
        "supplemental_threshold": threshold,
        "selection": "Maximize validation warning recall with at most +2 percentage points validation benign false positives; freeze before evaluating test.",
        "baseline": summarize(labels[test], old),
        "combined": summarize(labels[test], new),
    }
    if args.urlhaus_sample:
        with args.urlhaus_sample.open(encoding="utf-8-sig", newline="") as stream:
            samples = [
                (row["record_id"], validate_url(row["url"]))
                for row in csv.DictReader(stream)
            ]
        values = [value for _, value in samples]
        before = baseline.predict_proba(values)[:, 1] >= pointer["threshold"] * 0.6
        after = before | (learner.predict_proba(values)[:, 1] >= threshold)
        report["urlhaus_public_records"] = {
            "record_ids": [record_id for record_id, _ in samples],
            "tested": len(samples),
            "baseline_warnings": int(before.sum()),
            "combined_warnings": int(after.sum()),
        }
    print(json.dumps(report, indent=2), flush=True)
    report_dir = ROOT / "instance"
    report_dir.mkdir(exist_ok=True)
    (report_dir / "external-url-evaluation.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    if (
        args.publish
        and threshold < 1
        and report["combined"]["recall"] > report["baseline"]["recall"]
    ):
        model_dir = ROOT / "models"
        with TemporaryDirectory(dir=model_dir) as temporary:
            staged_model = Path(temporary) / "candidate.joblib"
            joblib.dump(learner, staged_model, compress=3)
            checksum = hashlib.sha256(staged_model.read_bytes()).hexdigest()
            version = "kaggle-domain-" + checksum[:12]
            artifact = f"url-threat-{version}.joblib"
            release = {
                "artifact": artifact,
                "version": version,
                "sha256": checksum,
                "threshold": threshold,
                "feature_schema": FEATURE_SCHEMA_VERSION,
            }
            staged_model.replace(model_dir / artifact)
            pointer = Path(temporary) / "url-threat-current.json"
            pointer.write_text(json.dumps(release, indent=2) + "\n", encoding="utf-8")
            pointer.replace(model_dir / pointer.name)


if __name__ == "__main__":
    main()
