"""Train candidate models; select model and threshold on validation, test once.

Run: python -m ml.train [--max-urls 120000]
URL inputs use raw strings plus a frozen public domain-popularity snapshot;
dataset-provided webpage features are never used.
"""

import argparse
import csv
import hashlib
import json
import re
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.svm import LinearSVC
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.preprocessing import (
    StandardScaler,
    FunctionTransformer,
    OneHotEncoder,
    OrdinalEncoder,
)

from app.features import (
    URLFeatures,
    URLCategories,
    FEATURE_NAMES,
    CATEGORY_NAMES,
    model_url_text,
    FEATURE_SCHEMA_VERSION,
)
from app.detection import validate_url
from app.model_types import ProbabilityEnsemble, OnlineURLClassifier

ROOT = Path(__file__).resolve().parents[1]
SEED = 42


def metrics(y, prob, threshold):
    pred = np.asarray(prob) >= threshold
    cm = confusion_matrix(y, pred, labels=[0, 1])
    return {
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, prob)),
        "false_positive_rate": float(cm[0, 1] / max(cm[0].sum(), 1)),
        "confusion_matrix": cm.tolist(),
        "threshold": float(threshold),
        "samples": len(y),
        "positive_samples": int(sum(y)),
        "negative_samples": int(len(y) - sum(y)),
    }


def group_key_url(value):
    host = (urlsplit(value).hostname or value).lower()
    # Offline conservative grouping handles common multi-label suffixes. See model card.
    parts = host.split(".")
    suffix = ".".join(parts[-2:])
    return (
        ".".join(parts[-3:])
        if suffix in ("co.uk", "com.au", "co.in", "com.br", "co.jp", "org.uk")
        else suffix
    )


def load_urls(maximum):
    path = ROOT / "data" / "raw" / "hf_urls.json"
    records = {}
    conflicts = set()
    hf = json.loads(path.read_text(encoding="utf-8"))
    if maximum and len(hf) > maximum:
        indices, _ = train_test_split(
            np.arange(len(hf)),
            train_size=maximum,
            stratify=[int(r["label"]) for r in hf],
            random_state=SEED,
        )
        hf = [hf[i] for i in indices]
    # A second independently sourced corpus contributes legitimate root domains.
    # Canonical model representation removes its HTTPS/www collection shortcut.
    with (ROOT / "data" / "raw" / "PhiUSIIL_Phishing_URL_Dataset.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        uci = [
            {"text": r["URL"], "label": 1 - int(r["label"])} for r in csv.DictReader(f)
        ]
    subset, _ = train_test_split(
        np.arange(len(uci)),
        train_size=min(100000, len(uci) - 1),
        stratify=[r["label"] for r in uci],
        random_state=SEED,
    )
    combined = hf + [uci[i] for i in subset]
    for row in combined:
        if len(row["text"].strip()) > 4096:
            continue
        try:
            value = validate_url(row["text"])
        except ValueError:
            continue
        label = int(row["label"])
        key = model_url_text(value)
        if key in records and records[key][1] != label:
            conflicts.add(key)
        records[key] = (value, label)
    for value in conflicts:
        records.pop(value, None)
    X = np.array([v[0] for v in records.values()], dtype=object)
    y = np.array([v[1] for v in records.values()])
    return X, y, np.array([group_key_url(x) for x in X]), len(conflicts)


def load_messages():
    records = {}
    conflicts = set()
    raw_rows = []
    for line in (
        (ROOT / "data" / "raw" / "SMSSpamCollection")
        .read_text(encoding="utf-8-sig")
        .splitlines()
    ):
        if "\t" not in line:
            continue
        label, text = line.split("\t", 1)
        raw_rows.append((label, text))
    with (ROOT / "data" / "raw" / "smishing.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        for row in csv.DictReader(f):
            raw_rows.append((row["LABEL"].strip().lower(), row["TEXT"]))
    for label, text in raw_rows:
        if label not in ("ham", "spam", "smishing"):
            raise ValueError("Unexpected message label: " + label)
        key = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().lower()
        y = int(label in ("spam", "smishing"))
        if key in records and records[key][1] != y:
            conflicts.add(key)
        records[key] = (text, y)
    for key in conflicts:
        records.pop(key, None)
    X = np.array([v[0] for v in records.values()], dtype=object)
    y = np.array([v[1] for v in records.values()])
    # Group templated campaigns, removing phone numbers, links and digit runs.
    groups = np.array(
        [
            re.sub(
                r"[^a-z0-9<>#]",
                "",
                re.sub(
                    r"\d+",
                    "#",
                    re.sub(
                        r"https?://\S+|www\.\S+",
                        "<url>",
                        unicodedata.normalize("NFKC", x).lower(),
                    ),
                ),
            )
            for x in X
        ]
    )
    return X, y, groups, len(conflicts)


def candidates(kind, url_mode="standard"):
    if kind == "url":
        result = {
            "url_logistic": Pipeline(
                [
                    (
                        "features",
                        FeatureUnion(
                            [
                                (
                                    "chars",
                                    TfidfVectorizer(
                                        analyzer="char",
                                        preprocessor=model_url_text,
                                        ngram_range=(2, 5),
                                        min_df=3,
                                        max_features=140000,
                                        sublinear_tf=True,
                                    ),
                                ),
                                (
                                    "words",
                                    TfidfVectorizer(
                                        preprocessor=model_url_text,
                                        token_pattern=r"[a-zA-Z0-9]{2,}",
                                        ngram_range=(1, 2),
                                        min_df=3,
                                        max_features=50000,
                                        sublinear_tf=True,
                                    ),
                                ),
                                (
                                    "categories",
                                    Pipeline(
                                        [
                                            ("extract", URLCategories()),
                                            (
                                                "encode",
                                                OneHotEncoder(
                                                    handle_unknown="infrequent_if_exist",
                                                    min_frequency=3,
                                                    max_categories=256,
                                                ),
                                            ),
                                        ]
                                    ),
                                ),
                                (
                                    "structure",
                                    Pipeline(
                                        [
                                            (
                                                "extract",
                                                URLFeatures(
                                                    use_reputation=url_mode
                                                    != "tfidf-streaming"
                                                ),
                                            ),
                                            (
                                                "log",
                                                FunctionTransformer(
                                                    np.log1p,
                                                    feature_names_out="one-to-one",
                                                ),
                                            ),
                                            ("scale", StandardScaler()),
                                            (
                                                "bound",
                                                FunctionTransformer(
                                                    np.clip,
                                                    kw_args={"a_min": -10, "a_max": 10},
                                                    feature_names_out="one-to-one",
                                                ),
                                            ),
                                        ]
                                    ),
                                ),
                            ],
                            transformer_weights={
                                "chars": 2.0,
                                "words": 1.0,
                                "structure": 0.5,
                                "categories": 1.0,
                            },
                        ),
                    ),
                    (
                        "classifier",
                        LogisticRegression(
                            C=3, max_iter=3000, solver="liblinear", random_state=SEED
                        ),
                    ),
                ]
            ),
            "url_gradient_boosting": Pipeline(
                [
                    (
                        "features",
                        FeatureUnion(
                            [
                                (
                                    "structure",
                                    URLFeatures(
                                        use_reputation=url_mode != "tfidf-streaming"
                                    ),
                                ),
                                (
                                    "categories",
                                    Pipeline(
                                        [
                                            ("extract", URLCategories()),
                                            (
                                                "encode",
                                                OrdinalEncoder(
                                                    handle_unknown="use_encoded_value",
                                                    unknown_value=-1,
                                                    max_categories=128,
                                                ),
                                            ),
                                        ]
                                    ),
                                ),
                            ]
                        ),
                    ),
                    (
                        "classifier",
                        HistGradientBoostingClassifier(
                            max_iter=300,
                            max_leaf_nodes=63,
                            categorical_features=list(
                                range(
                                    len(FEATURE_NAMES),
                                    len(FEATURE_NAMES) + len(CATEGORY_NAMES),
                                )
                            ),
                            learning_rate=0.1,
                            l2_regularization=2,
                            random_state=SEED,
                        ),
                    ),
                ]
            ),
        }
        if url_mode in ("streaming", "tfidf-streaming"):
            del result["url_logistic"]
            result["url_streaming_fine"] = OnlineURLClassifier(
                alpha=1e-6,
                verbose=True,
                use_reputation=url_mode != "tfidf-streaming",
                text_mode="tfidf" if url_mode == "tfidf-streaming" else "hashing",
            )
            result["url_streaming_regularized"] = OnlineURLClassifier(
                alpha=1e-5,
                verbose=True,
                use_reputation=url_mode != "tfidf-streaming",
                text_mode="tfidf" if url_mode == "tfidf-streaming" else "hashing",
            )
        return result

    def features():
        return FeatureUnion(
            [
                (
                    "words",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        min_df=2,
                        sublinear_tf=True,
                        max_features=30000,
                    ),
                ),
                (
                    "chars",
                    TfidfVectorizer(
                        analyzer="char",
                        ngram_range=(3, 5),
                        min_df=2,
                        sublinear_tf=True,
                        max_features=30000,
                    ),
                ),
            ]
        )

    return {
        "message_logistic": Pipeline(
            [
                ("features", features()),
                (
                    "classifier",
                    LogisticRegression(C=8, max_iter=500, random_state=SEED),
                ),
            ]
        ),
        "message_svm": Pipeline(
            [
                ("features", features()),
                (
                    "classifier",
                    CalibratedClassifierCV(LinearSVC(C=2, random_state=SEED), cv=3),
                ),
            ]
        ),
        "message_complement_nb": Pipeline(
            [("features", features()), ("classifier", ComplementNB(alpha=0.3))]
        ),
    }


def train(kind, maximum, url_mode="standard"):
    start = time.monotonic()
    X, y, groups, conflicts = load_urls(maximum) if kind == "url" else load_messages()
    dev, test = next(
        GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED).split(
            X, y, groups
        )
    )
    tr0, va0 = next(
        GroupShuffleSplit(n_splits=1, test_size=0.17647, random_state=SEED + 1).split(
            X[dev], y[dev], groups[dev]
        )
    )
    tr, val = dev[tr0], dev[va0]
    print(kind, "split", len(tr), len(val), len(test), flush=True)
    scores, trained, validation_outputs = {}, {}, {}
    for name, model in candidates(kind, url_mode).items():
        print("Training", name, flush=True)
        model.fit(X[tr].tolist(), y[tr])
        prob = model.predict_proba(X[val].tolist())[:, 1]
        validation_outputs[name] = prob
        # Tune operating point using validation data only.
        options = [metrics(y[val], prob, t) for t in np.arange(0.15, 0.851, 0.025)]
        best = max(options, key=lambda m: (m["f1"], m["precision"]))
        scores[name] = best
        trained[name] = model
        print(name, json.dumps(best), flush=True)
    # Additional combinations are chosen solely on validation data, never test data.
    names = list(trained)
    for i, left in enumerate(names):
        for right in names[i + 1 :]:
            for weight in (0.25, 0.5, 0.75):
                prob = validation_outputs[left] * weight + validation_outputs[right] * (
                    1 - weight
                )
                options = [
                    metrics(y[val], prob, t) for t in np.arange(0.15, 0.851, 0.025)
                ]
                best = max(options, key=lambda m: (m["f1"], m["precision"]))
                name = f"ensemble_{left}_{right}_{weight}"
                scores[name] = best
                trained[name] = ProbabilityEnsemble(
                    [trained[left], trained[right]], [weight, 1 - weight]
                )
    winner = max(scores, key=lambda k: scores[k]["f1"])
    model, threshold = trained[winner], scores[winner]["threshold"]
    test_prob = model.predict_proba(X[test].tolist())[:, 1]
    result = metrics(y[test], test_prob, threshold)
    version = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = ROOT / "models"
    out.mkdir(exist_ok=True)
    artifact = out / f"{kind}-{version}.joblib"
    joblib.dump(model, artifact, compress=3)
    report = {
        "kind": kind,
        "version": version,
        "selected_model": winner,
        "artifact": artifact.name,
        "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "validation_candidates": scores,
        "test": result,
        "random_seed": SEED,
        "training_mode": url_mode if kind == "url" else "text",
        "hf_sample_limit": maximum if kind == "url" else None,
        "reproduce_command": f"python -m ml.train --kind {kind} --max-urls {maximum} --url-mode {url_mode}",
        "splits": {"train": len(tr), "validation": len(val), "test": len(test)},
        "group_overlap": len(set(groups[tr]) & set(groups[test])),
        "conflicting_duplicates_removed": conflicts,
        "unique_records_used": len(X),
        "training_seconds": round(time.monotonic() - start, 2),
        "dataset": "HF raw URL compilation + UCI PhiUSIIL, formatting-neutral representation"
        if kind == "url"
        else "UCI SMS Spam + Mendeley SMS phishing v1; positive = spam or smishing",
        "representation": "Transport/www neutral lexical features + structure + frozen public domain popularity"
        if kind == "url"
        else "Word and character TF-IDF",
        "limitations": [
            "URL hostname-group split uses offline suffix approximation, not full public suffix list.",
            "Static historical corpus; no external or future-domain evaluation.",
            "Message labels measure SMS spam/smishing, not all scam or phishing categories.",
        ],
    }
    report["feature_schema"] = (
        FEATURE_SCHEMA_VERSION if kind == "url" else "message-tfidf-v1"
    )
    if kind == "url":
        context = URLFeatures(use_reputation=True).fit([])
        if url_mode == "tfidf-streaming":
            report["diagnostic_popularity_reference"] = context.reference_metadata_
            report["representation"] = (
                "Transport/www neutral training-only sampled character TF-IDF + numeric/category structure; no popularity inputs"
            )
        else:
            report["offline_popularity"] = context.reference_metadata_
        ranked = np.asarray([context.domain_rank(value) > 0 for value in X[test]])
        report["popularity_test_subsets"] = {
            name: metrics(y[test][mask], test_prob[mask], threshold)
            for name, mask in (("ranked", ranked), ("unranked", ~ranked))
            if len(np.unique(y[test][mask])) == 2
        }
        report["limitations"].append(
            "Contemporary popularity metadata on historical labels can introduce temporal and collection bias; not a future-blind evaluation. Popular domains can host phishing."
        )
    report_name = f"{kind}-{version}-report.json"
    (out / report_name).write_text(json.dumps(report, indent=2), encoding="utf-8")
    latest_report = out / f"{kind}-report.tmp"
    latest_report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    latest_report.replace(out / f"{kind}-report.json")
    # Atomic pointer file makes model switches visible without serving partial artifacts.
    pointer = out / f"{kind}-current.tmp"
    pointer.write_text(
        json.dumps(
            {
                "artifact": artifact.name,
                "version": version,
                "sha256": report["sha256"],
                "threshold": threshold,
                "feature_schema": report["feature_schema"],
                "report": report_name,
                "uses_offline_popularity": kind == "url"
                and url_mode != "tfidf-streaming",
            }
        ),
        encoding="utf-8",
    )
    pointer.replace(out / f"{kind}-current.json")
    print("TEST", kind, json.dumps(result), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-urls", type=int, default=240000)
    parser.add_argument("--kind", choices=["url", "message", "both"], default="both")
    parser.add_argument(
        "--url-mode",
        choices=["standard", "streaming", "tfidf-streaming"],
        default="standard",
    )
    args = parser.parse_args()
    for kind in ["url", "message"] if args.kind == "both" else [args.kind]:
        train(kind, args.max_urls, args.url_mode)


if __name__ == "__main__":
    main()
