"""Evaluate page evidence on grouped data with a development-only threshold."""

import argparse
import csv
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import precision_recall_curve
from sklearn.model_selection import GroupShuffleSplit

from app.detection import Detector, validate_url
from app.page_evidence import (
    PAGE_METRIC_NAMES,
    expanded_page_features,
    page_model_features,
    parse_page_metrics,
)
from app.url_risk import fused_output, url_evidence
from ml.train import group_key_url

ROOT = Path(__file__).resolve().parents[1]
PROXY_COLUMNS = (
    "no_of_forms",
    "no_of_Images",
    "no_of_hyperlinks",
    "no_of_internal_links",
    "no_of_external_links",
    "no_of_null_links",
    "has_missing_title",
    "Script_loaded_from_ext_domain",
)


def load_rows(path, proxy):
    entries = {}
    conflicts = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            try:
                url = validate_url(row["url"].strip())
                label = int(row["label"])
                counts = [
                    min(2048, int(row[name] or 0))
                    for name in (PROXY_COLUMNS if proxy else PAGE_METRIC_NAMES)
                ]
                if not proxy:
                    parse_page_metrics(counts)
            except ValueError:
                continue
            if label not in (0, 1):
                raise ValueError("Expected binary phishing labels.")
            if url in entries and entries[url][0] != label:
                conflicts.add(url)
            entries.setdefault(url, (label, counts))
    urls = [url for url in entries if url not in conflicts]
    labels, counts = zip(*(entries[url] for url in urls), strict=True)
    return urls, np.asarray(labels), np.asarray(counts)


def split(indices, labels, groups, size, seed):
    train, test = next(
        GroupShuffleSplit(n_splits=1, test_size=size, random_state=seed).split(
            indices, labels[indices], groups[indices]
        )
    )
    return indices[train], indices[test]


def select_cutoff(labels, outputs):
    precision, recall, thresholds = precision_recall_curve(labels, outputs)
    eligible = np.flatnonzero((thresholds > 0) & (thresholds < 1))
    best = max(
        eligible,
        key=lambda i: (min(precision[i], recall[i]), precision[i], thresholds[i]),
    )
    return float(thresholds[best])


def fit_candidate(features, labels, train, validation):
    candidates = []
    for leaves, minimum, regularization in ((15, 20, 1), (31, 25, 3), (63, 30, 6)):
        model = HistGradientBoostingClassifier(
            max_iter=240,
            max_leaf_nodes=leaves,
            min_samples_leaf=minimum,
            l2_regularization=regularization,
            random_state=99,
        ).fit(features[train], labels[train])
        outputs = model.predict_proba(features[validation])[:, 1]
        cutoff = select_cutoff(labels[validation], outputs)
        measured = report(labels[validation], outputs >= cutoff)
        candidates.append(
            (min(measured["precision"], measured["recall"]), model, cutoff, measured)
        )
    _, model, cutoff, measured = max(candidates, key=lambda candidate: candidate[0])
    return model, cutoff, measured


def report(labels, prediction):
    positive = labels == 1
    tp = int((positive & prediction).sum())
    fp = int((~positive & prediction).sum())
    fn = int((positive & ~prediction).sum())
    tn = int((~positive & ~prediction).sum())
    return {
        "true_warnings": tp,
        "false_warnings": fp,
        "missed_phishing": fn,
        "correct_clear": tn,
        "precision": tp / (tp + fp) if tp + fp else 0,
        "recall": tp / (tp + fn),
        "false_positive_rate": fp / (fp + tn),
        "accuracy": (tp + tn) / len(labels),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--published-proxies", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--base-source-domains",
        type=Path,
        help="Optional newline-delimited group keys seen in the underlying models' source corpora.",
    )
    args = parser.parse_args()
    urls, labels, counts = load_rows(args.dataset, args.published_proxies)
    groups = np.asarray([group_key_url(url) for url in urls], dtype=object)
    dev, test = split(np.arange(len(urls)), labels, groups, 0.25, 4691)
    train, validation = split(dev, labels, groups, 0.28, 4055)
    unseen = None
    if args.base_source_domains:
        previous_groups = set(
            args.base_source_domains.read_text(encoding="utf-8").splitlines()
        )
        unseen = test[
            np.asarray([groups[index] not in previous_groups for index in test])
        ]
    detector = Detector(ROOT)
    primary, primary_pointer = detector.model("url")
    supplemental, supplemental_pointer = detector.model("url-threat")
    policy = detector.profile()["url_risk_policy"]
    p = primary.predict_proba(urls)[:, 1]
    a = supplemental.predict_proba(urls)[:, 1]
    address = np.asarray(
        [url_evidence(url, x, y) for url, x, y in zip(urls, p, a, strict=True)]
    )
    report_card = {
        "dataset_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
        "published_proxies": args.published_proxies,
        "rows": {"train": len(train), "validation": len(validation), "test": len(test)},
        "domain_groups": {
            name: len(set(groups[indices]))
            for name, indices in (
                ("train", train),
                ("validation", validation),
                ("test", test),
            )
        },
    }
    previous = np.asarray(
        [fused_output(urls[i], p[i], a[i], policy) >= policy["warning"] for i in test]
    )
    report_card["current_url_warning"] = report(labels[test], previous)
    for name, features in (
        ("address_only", address),
        (
            "with_page_counts",
            np.asarray(
                [
                    page_model_features(features, metrics)
                    for features, metrics in zip(address, counts, strict=True)
                ]
            ),
        ),
        (
            "expanded_page",
            np.asarray(
                [
                    expanded_page_features(url, features, metrics)
                    for url, features, metrics in zip(
                        urls, address, counts, strict=True
                    )
                ]
            ),
        ),
    ):
        model, cutoff, validation_metrics = fit_candidate(
            features, labels, train, validation
        )
        held = report(labels[test], model.predict_proba(features[test])[:, 1] >= cutoff)
        report_card[name] = {
            "threshold": cutoff,
            "validation": validation_metrics,
            "holdout": held,
            "passes_95_gate": min(held["precision"], held["recall"]) >= 0.95,
        }
        if unseen is not None and len(np.unique(labels[unseen])) == 2:
            report_card[name]["unseen_base_source_domains"] = report(
                labels[unseen], model.predict_proba(features[unseen])[:, 1] >= cutoff
            )
        if name == "expanded_page" and not args.published_proxies:
            artifact = args.output.with_suffix(".joblib")
            joblib.dump(model, artifact, compress=3)
            pointer = {
                "artifact": artifact.name,
                "version": "url-page-experiment-v2",
                "feature_schema": "url-page-v2",
                "threshold": cutoff,
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "depends_on": {
                    "url": primary_pointer["sha256"],
                    "url-threat": supplemental_pointer["sha256"],
                },
            }
            args.output.with_name("url-page-current.json").write_text(
                json.dumps(pointer, indent=2) + "\n", encoding="utf-8"
            )
    args.output.write_text(json.dumps(report_card, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report_card, indent=2))


if __name__ == "__main__":
    main()
