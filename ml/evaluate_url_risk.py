"""Fit the URL evidence combiner on development groups and score a fixed holdout.

Each input NPZ contains urls, labels, base and aux arrays. Base and aux are
outputs from the exact artifacts named by the current model pointers.
"""

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit

from app.detection import Detector
from app.url_risk import corroborated, url_evidence
from ml.evaluate_external_urls import summarize
from ml.evaluate_external_urls import SEED, load_data, sample
from ml.train import group_key_url


def prepare(corpus, development, holdout, detector):
    urls, labels = load_data(corpus)
    groups = [group_key_url(url) for url in urls]
    dev, test = next(
        GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED).split(
            urls, labels, groups
        )
    )
    train, validation = next(
        GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED + 1).split(
            urls[dev], labels[dev], [groups[index] for index in dev]
        )
    )
    rng = np.random.default_rng(SEED)
    sample(
        dev[train], 140_000, rng
    )  # Preserve the original benchmark's sampling sequence.
    primary, _ = detector.model("url")
    supplemental, _ = detector.model("url-threat")
    for path, indices in (
        (development, sample(dev[validation], 30_000, rng)),
        (holdout, sample(test, 35_000, rng)),
    ):
        values = urls[indices].tolist()
        np.savez_compressed(
            path,
            urls=np.asarray(values, dtype=str),
            labels=labels[indices].astype(str),
            base=primary.predict_proba(values)[:, 1],
            aux=supplemental.predict_proba(values)[:, 1],
        )


def read(path):
    with np.load(path) as rows:
        urls, labels, base, aux = (
            rows[name] for name in ("urls", "labels", "base", "aux")
        )
    features = np.asarray(
        [url_evidence(url, p, a) for url, p, a in zip(urls, base, aux, strict=True)]
    )
    return urls, labels, features, (base >= 0.30) | (aux >= 0.87)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("development", type=Path)
    parser.add_argument("holdout", type=Path)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument(
        "--corpus", type=Path, help="Rebuild both cached cohorts from the original CSV."
    )
    args = parser.parse_args()
    detector = Detector(Path(__file__).resolve().parents[1])
    if args.corpus:
        prepare(args.corpus, args.development, args.holdout, detector)
    urls, labels, features, _ = read(args.development)
    held_urls, held_labels, held_features, baseline = read(args.holdout)
    groups = [group_key_url(url) for url in urls]
    if set(groups) & {group_key_url(url) for url in held_urls}:
        raise ValueError("Development and holdout domain groups overlap.")
    labels_binary = labels != "benign"
    fit, tune = next(
        GroupShuffleSplit(n_splits=1, test_size=0.35, random_state=105).split(
            features, labels_binary, groups
        )
    )
    combiner = LogisticRegression(max_iter=1000).fit(features[fit], labels_binary[fit])
    tuned = combiner.predict_proba(features[tune])[:, 1]
    positive = labels_binary[tune]
    cutoffs = np.linspace(0.05, 0.99, 189)
    warning = next(x for x in cutoffs if np.mean(tuned[~positive] >= x) <= 0.08)
    dangerous = next(
        x
        for x in cutoffs
        if x >= max(warning + 0.1, 0.85) and np.mean(tuned[~positive] >= x) <= 0.015
    )
    held = combiner.predict_proba(held_features)[:, 1]
    candidate = {
        "version": "url-evidence-v1",
        "models": {
            kind: detector.pointer(kind)["sha256"] for kind in ("url", "url-threat")
        },
        "intercept": float(combiner.intercept_[0]),
        "weights": combiner.coef_[0].tolist(),
        "warning": float(warning),
        "dangerous": float(dangerous),
        "primary_confirmation": 0.30,
    }
    args.candidate.write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "development_fit": len(fit),
                "development_tune": len(tune),
                "baseline": summarize(held_labels, baseline),
                "candidate_warning": summarize(held_labels, held >= warning),
                "candidate_dangerous": summarize(
                    held_labels,
                    (held >= dangerous) & corroborated(held_features[:, 0], candidate),
                ),
                "cutoffs": [warning, dangerous],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
