"""Compare frozen v3/v4 blends on validation with subgroup non-regression guards.

This is an internal follow-up experiment, not a fresh blind benchmark. Neither
component is refitted. Final test outputs are computed only after selection.
"""

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.model_selection import GroupShuffleSplit

from app.features import FEATURE_SCHEMA_VERSION, URLFeatures
from app.model_types import ProbabilityEnsemble, adapt_trusted_v3_model
from ml.train import load_urls, metrics

ROOT = Path(__file__).resolve().parents[1]
BASELINE = "20261103T183952Z"
CANDIDATE = "20261103T192738Z"


def verified_model(report):
    path = ROOT / "models" / report["artifact"]
    if (
        path.name != report["artifact"]
        or hashlib.sha256(path.read_bytes()).hexdigest() != report["sha256"]
    ):
        raise ValueError("Trusted model checksum/path mismatch")
    return joblib.load(path)


def main():
    start = time.monotonic()
    baseline_report = json.loads(
        (ROOT / "models" / f"url-{BASELINE}-report.json").read_text(encoding="utf-8")
    )
    current_report = json.loads(
        (ROOT / "models" / f"url-{CANDIDATE}-report.json").read_text(encoding="utf-8")
    )
    if (
        baseline_report["feature_schema"] != "url-lexical-v3"
        or current_report["feature_schema"] != FEATURE_SCHEMA_VERSION
    ):
        raise ValueError("Expected trusted v3 baseline and v4 popularity candidate")
    if baseline_report["splits"] != current_report["splits"]:
        raise ValueError("Blend requires identical training/validation/test partitions")
    baseline = adapt_trusted_v3_model(verified_model(baseline_report))
    candidate = verified_model(current_report)
    X, y, groups, _ = load_urls(0)
    dev, test = next(
        GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=42).split(
            X, y, groups
        )
    )
    _, va0 = next(
        GroupShuffleSplit(n_splits=1, test_size=0.17647, random_state=43).split(
            X[dev], y[dev], groups[dev]
        )
    )
    val = dev[va0]
    if (
        len(val) != current_report["splits"]["validation"]
        or len(test) != current_report["splits"]["test"]
    ):
        raise ValueError("Data split changed")
    context = URLFeatures(use_reputation=True).fit([])
    ranked = np.asarray([context.domain_rank(value) > 0 for value in X[val]])
    print("Predicting frozen components on validation", flush=True)
    left = baseline.predict_proba(X[val].tolist())[:, 1]
    right = candidate.predict_proba(X[val].tolist())[:, 1]
    old_cutoff = baseline_report["test"]["threshold"]
    old_ranked = metrics(y[val][ranked], left[ranked], old_cutoff)
    old_unranked = metrics(y[val][~ranked], left[~ranked], old_cutoff)
    choices = []
    thresholds = sorted(set(np.arange(0.15, 0.851, 0.025).tolist() + [old_cutoff]))
    for weight in np.linspace(0, 1, 11):
        outputs = left * (1 - weight) + right * weight
        for cutoff in thresholds:
            overall = metrics(y[val], outputs, cutoff)
            ranked_metrics = metrics(y[val][ranked], outputs[ranked], cutoff)
            unranked_metrics = metrics(y[val][~ranked], outputs[~ranked], cutoff)
            feasible = (
                ranked_metrics["recall"] + 1e-12 >= old_ranked["recall"]
                and unranked_metrics["false_positive_rate"]
                <= old_unranked["false_positive_rate"] + 1e-12
            )
            choices.append(
                {
                    "popularity_weight": float(weight),
                    "metrics": overall,
                    "ranked": ranked_metrics,
                    "unranked": unranked_metrics,
                    "feasible": feasible,
                }
            )
    selected = max(
        (c for c in choices if c["feasible"]),
        key=lambda c: (c["metrics"]["f1"], c["metrics"]["precision"]),
    )
    weight, cutoff = selected["popularity_weight"], selected["metrics"]["threshold"]
    print("VALIDATION SELECTION", json.dumps(selected), flush=True)
    if weight == 0:
        (ROOT / "models/url-blend-validation.json").write_text(
            json.dumps(selected, indent=2), encoding="utf-8"
        )
        print(
            "No nonzero popularity blend satisfies validation guards; active pointer unchanged.",
            flush=True,
        )
        return
    model = ProbabilityEnsemble([baseline, candidate], [1 - weight, weight])
    model.component_names_ = [
        "URL-only baseline ensemble",
        "Offline-popularity ensemble",
    ]
    # Test data is evaluated only after weights/cutoff/constraints are frozen above.
    test_outputs = model.predict_proba(X[test].tolist())[:, 1]
    test_ranked = np.asarray([context.domain_rank(value) > 0 for value in X[test]])
    result = metrics(y[test], test_outputs, cutoff)
    report = current_report.copy()
    version = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    artifact = ROOT / "models" / f"url-{version}.joblib"
    joblib.dump(model, artifact, compress=3)
    report.update(
        version=version,
        selected_model="validation_constrained_v3_v4_blend",
        artifact=artifact.name,
        sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        test=result,
        training_mode="frozen-component-validation-blend",
        reproduce_command="python -m ml.blend_urls (requires recorded component artifacts)",
        training_seconds=round(time.monotonic() - start, 2),
    )
    report["component_artifacts"] = [
        baseline_report["artifact"],
        current_report["artifact"],
    ]
    report["validation_candidates"] = {
        f"blend_{c['popularity_weight']:.1f}_cutoff_{c['metrics']['threshold']:.3f}": c[
            "metrics"
        ]
        for c in choices
    }
    report["validation_subgroup_constraints"] = {
        "ranked_recall_min": old_ranked["recall"],
        "unranked_fpr_max": old_unranked["false_positive_rate"],
        "selection": selected,
        "candidate_count": len(choices),
        "feasible_count": sum(c["feasible"] for c in choices),
    }
    report["popularity_test_subsets"] = {
        name: metrics(y[test][mask], test_outputs[mask], cutoff)
        for name, mask in (("ranked", test_ranked), ("unranked", ~test_ranked))
    }
    report["limitations"] = list(report["limitations"]) + [
        "Blend is a follow-up internal experiment after subgroup diagnostics. Validation subgroup constraints do not guarantee test or future subgroup non-regression."
    ]
    name = f"url-{version}-report.json"
    (ROOT / "models" / name).write_text(json.dumps(report, indent=2), encoding="utf-8")
    (ROOT / "models/url-report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    temporary = ROOT / "models/url-current.tmp"
    temporary.write_text(
        json.dumps(
            {
                "artifact": artifact.name,
                "version": version,
                "sha256": report["sha256"],
                "threshold": cutoff,
                "feature_schema": FEATURE_SCHEMA_VERSION,
                "report": name,
            }
        ),
        encoding="utf-8",
    )
    temporary.replace(ROOT / "models/url-current.json")
    print("TEST", json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
