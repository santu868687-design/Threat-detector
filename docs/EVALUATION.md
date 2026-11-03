# Measured model evaluation

Generated 2026-11-03T19:59:39.055196+00:00 from current model pointers.

These are internal historical-corpus results. They are not a guarantee for
future threats or a production security certification. See DATASETS.md and
MODEL_CARD.md for collection-bias findings, scope, split and scoring details.

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Test rows |
|---|---:|---:|---:|---:|---:|---:|
| url | 91.22% | 90.82% | 88.11% | 89.45% | 6.50% | 133,689 |
| message | 98.71% | 98.77% | 94.12% | 96.39% | 0.26% | 931 |

The 95%+ accuracy/precision/recall figures were aspirational, not promised.
Any metric below 95% remains a documented target shortfall. Do not replace
these figures with the rejected formatting-biased experiment.

## Url model

Selected: `ensemble_url_gradient_boosting_url_streaming_fine_0.5`; version `20261103T195827Z`.
Dataset/representation: HF raw URL compilation + UCI PhiUSIIL, formatting-neutral representation; Transport/www neutral training-only sampled character TF-IDF + numeric/category structure; no popularity inputs.

Train / validation / test: 609,155 / 153,701 / 133,689.
Test negatives: 77,267; positives: 56,422.
Raw binary cutoff: 0.500; display Dangerous boundary: 70.
ROC AUC: 0.9607. Training/test group overlap: 0.

| Actual / predicted | Negative | Positive |
|---|---:|---:|
| Negative | 72242 (TN) | 5025 (FP) |
| Positive | 6708 (FN) | 49714 (TP) |

Candidate models/thresholds were compared on validation F1; the full
candidate measurements are in `models/url-report.json`.

Popularity is used only for diagnostic grouping, not as a model input.
Reference: Majestic Million, Majestic, CC BY 3.0 Unported; downloaded 2026-11-03T19:08:25.984208+00:00.
Snapshot SHA-256: `f2048bbf3f6a322af38f87d89db8333be708b47b3200e6b394fcb5a80ea1c865`.
Contemporary metadata on historical labels has temporal/source-bias limitations.
These internal diagnostic results are not a future-blind benchmark.

| Reference subset | Rows | Accuracy | Precision | Recall | False-positive rate |
|---|---:|---:|---:|---:|---:|
| ranked | 62,662 | 93.64% | 72.91% | 82.27% | 4.64% |
| unranked | 71,027 | 89.10% | 94.49% | 89.11% | 10.94% |

Popularity never guarantees safety; compromised popular domains remain a limitation.

## Message model

Selected: `ensemble_message_svm_message_complement_nb_0.75`; version `20261103T173731Z`.
Dataset/representation: UCI SMS Spam + Mendeley SMS phishing v1; positive = spam or smishing; Word and character TF-IDF.

Train / validation / test: 4,257 / 916 / 931.
Test negatives: 761; positives: 170.
Raw binary cutoff: 0.500; display Dangerous boundary: 70.
ROC AUC: 0.9973. Training/test group overlap: 0.

| Actual / predicted | Negative | Positive |
|---|---:|---:|
| Negative | 759 (TN) | 2 (FP) |
| Positive | 10 (FN) | 160 (TP) |

Candidate models/thresholds were compared on validation F1; the full
candidate measurements are in `models/message-report.json`.

## Interpretation and verification limits

- Positive means phishing URL or SMS spam/smishing, respectively.
- The message test set is small and imbalanced; report counts with percentages.
- Test metrics evaluate binary labels, not a three-class Safe/Suspicious/Dangerous truth.
- Observed warning-rule accuracy and actual browser warning effectiveness are not measured by these scores.
- Source/campaign drift and bare-root URL errors remain possible.
- Several internal experiments were inspected during development; no external blind validation is claimed.
