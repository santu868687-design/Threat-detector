"""Generate an honest evaluation document from current versioned model reports."""

import json
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]


def main():
    reports = {}
    for kind in ("url", "message"):
        pointer = json.loads(
            (ROOT / "models" / f"{kind}-current.json").read_text(encoding="utf-8")
        )
        path = ROOT / "models" / pointer.get("report", f"{kind}-report.json")
        reports[kind] = json.loads(path.read_text(encoding="utf-8"))
    lines = [
        "# Measured model evaluation",
        "",
        f"Generated {datetime.now(timezone.utc).isoformat()} from current model pointers.",
        "",
        "These are internal historical-corpus results. They are not a guarantee for",
        "future threats or a production security certification. See DATASETS.md and",
        "MODEL_CARD.md for collection-bias findings, scope, split and scoring details.",
        "",
        "| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Test rows |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for kind, r in reports.items():
        m = r["test"]
        vals = [
            f"{m[k] * 100:.2f}%"
            for k in ("accuracy", "precision", "recall", "f1", "false_positive_rate")
        ]
        lines.append("| " + kind + " | " + " | ".join(vals) + f" | {m['samples']:,} |")
    lines += [
        "",
        "The 95%+ accuracy/precision/recall figures were aspirational, not promised.",
        "Any metric below 95% remains a documented target shortfall. Do not replace",
        "these figures with the rejected formatting-biased experiment.",
        "",
    ]
    for kind, r in reports.items():
        m = r["test"]
        cm = m["confusion_matrix"]
        lines += [
            f"## {kind.title()} model",
            "",
            f"Selected: `{r['selected_model']}`; version `{r['version']}`.",
            f"Dataset/representation: {r.get('dataset', 'See DATASETS.md')}; {r.get('representation', 'see model card')}.",
            "",
            f"Train / validation / test: {r['splits']['train']:,} / {r['splits']['validation']:,} / {r['splits']['test']:,}.",
            f"Test negatives: {m['negative_samples']:,}; positives: {m['positive_samples']:,}.",
            f"Raw binary cutoff: {m['threshold']:.3f}; display Dangerous boundary: 70.",
            f"ROC AUC: {m['roc_auc']:.4f}. Training/test group overlap: {r['group_overlap']}.",
            "",
            "| Actual / predicted | Negative | Positive |",
            "|---|---:|---:|",
            f"| Negative | {cm[0][0]} (TN) | {cm[0][1]} (FP) |",
            f"| Positive | {cm[1][0]} (FN) | {cm[1][1]} (TP) |",
            "",
            "Candidate models/thresholds were compared on validation F1; the full",
            f"candidate measurements are in `models/{kind}-report.json`.",
            "",
        ]
        if r.get("offline_popularity") or r.get("diagnostic_popularity_reference"):
            reference = (
                r.get("offline_popularity") or r["diagnostic_popularity_reference"]
            )
            lines += [
                "This URL model uses frozen public popularity context in addition to URL features."
                if r.get("offline_popularity")
                else "Popularity is used only for diagnostic grouping, not as a model input.",
                f"Reference: {reference['attribution']}, {reference['license']}; downloaded {reference['downloaded_at']}.",
                f"Snapshot SHA-256: `{reference['sha256']}`.",
                "Contemporary metadata on historical labels has temporal/source-bias limitations.",
                "These internal diagnostic results are not a future-blind benchmark.",
                "",
                "| Reference subset | Rows | Accuracy | Precision | Recall | False-positive rate |",
                "|---|---:|---:|---:|---:|---:|",
            ]
            for name, subset in r["popularity_test_subsets"].items():
                values = " | ".join(
                    f"{subset[key] * 100:.2f}%"
                    for key in (
                        "accuracy",
                        "precision",
                        "recall",
                        "false_positive_rate",
                    )
                )
                lines.append(f"| {name} | {subset['samples']:,} | {values} |")
            lines += [
                "",
                "Popularity never guarantees safety; compromised popular domains remain a limitation.",
                "",
            ]
    lines += [
        "## Interpretation and verification limits",
        "",
        "- Positive means phishing URL or SMS spam/smishing, respectively.",
        "- The message test set is small and imbalanced; report counts with percentages.",
        "- Test metrics evaluate binary labels, not a three-class Safe/Suspicious/Dangerous truth.",
        "- Observed warning-rule accuracy and actual browser warning effectiveness are not measured by these scores.",
        "- Source/campaign drift and bare-root URL errors remain possible.",
        "- Several internal experiments were inspected during development; no external blind validation is claimed.",
        "",
    ]
    (ROOT / "docs" / "EVALUATION.md").write_text("\n".join(lines), encoding="utf-8")
    print("Updated docs/EVALUATION.md")


if __name__ == "__main__":
    main()
