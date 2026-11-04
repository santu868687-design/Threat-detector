"""Evaluate a second-stage model and threshold against the frozen release split."""

import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import GroupShuffleSplit

from app.features import URLFeatures
from ml.train import SEED, load_messages, load_urls, metrics

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("accuracy", "precision", "recall")


def predict_inputs(kind, model, inputs):
    components = getattr(model, "models", [model])
    columns = [component.predict_proba(inputs)[:, 1] for component in components]
    if kind == "url":
        columns.append(URLFeatures().transform(inputs))
    else:
        columns.extend(
            [
                [len(value) for value in inputs],
                [sum(c.isdigit() for c in value) for value in inputs],
                [value.count("!") for value in inputs],
            ]
        )
    return np.column_stack(columns)


def score_thresholds(labels, scores):
    # A fixed grid is selected on validation only.
    results = [
        metrics(labels, scores, cutoff) for cutoff in np.linspace(0.05, 0.95, 37)
    ]
    return max(results, key=selection_key)


def selection_key(result):
    meets_target = all(result[key] >= 0.95 for key in TARGETS)
    return (meets_target, result["f1"], result["precision"])


def audit(kind):
    print(f"Evaluating {kind}", flush=True)
    pointer = json.loads((ROOT / "models" / f"{kind}-current.json").read_text())
    model = joblib.load(ROOT / "models" / pointer["artifact"])
    X, y, groups, _ = load_urls(0) if kind == "url" else load_messages()
    dev, test = next(
        GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED).split(
            X, y, groups
        )
    )
    _, val_relative = next(
        GroupShuffleSplit(n_splits=1, test_size=0.17647, random_state=SEED + 1).split(
            X[dev], y[dev], groups[dev]
        )
    )
    val = dev[val_relative]
    fit, select = next(
        GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=SEED + 2).split(
            X[val], y[val], groups[val]
        )
    )
    val_inputs = X[val].tolist()
    val_features = predict_inputs(kind, model, val_inputs)
    baseline_scores = model.predict_proba(val_inputs)[:, 1]
    stack = HistGradientBoostingClassifier(
        max_iter=120, max_leaf_nodes=15, l2_regularization=3, random_state=SEED
    )
    stack.fit(val_features[fit], y[val][fit])
    frozen = metrics(y[val][select], baseline_scores[select], pointer["threshold"])
    tuned = score_thresholds(y[val][select], baseline_scores[select])
    stacked = score_thresholds(
        y[val][select], stack.predict_proba(val_features[select])[:, 1]
    )
    options = {"release": frozen, "retuned": tuned, "stacked": stacked}
    selected = max(options, key=lambda name: selection_key(options[name]))
    print(f"{kind} selected {selected} on validation", flush=True)
    test_inputs = X[test].tolist()
    test_scores = (
        stack.predict_proba(predict_inputs(kind, model, test_inputs))[:, 1]
        if selected == "stacked"
        else model.predict_proba(test_inputs)[:, 1]
    )
    return {
        "release_version": pointer["version"],
        "validation_fit_rows": len(fit),
        "validation_selection_rows": len(select),
        "validation": options,
        "selected": selected,
        "test": metrics(y[test], test_scores, options[selected]["threshold"]),
    }


def main():
    report = {
        "protocol": "Frozen models, grouped validation split for stacking and selection, historical test reused for comparison. Experimental only."
    }
    for kind in ("message", "url"):
        report[kind] = audit(kind)
        print(json.dumps(report[kind]), flush=True)
        (ROOT / "docs" / "TARGET_EXPERIMENT.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )


if __name__ == "__main__":
    main()
