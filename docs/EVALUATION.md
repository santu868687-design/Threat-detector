# Measured model evaluation

Generated 2026-11-03T17:41:08.021385+00:00 from current model pointers.

These are internal historical-corpus results. They are not a guarantee for
future threats or a production security certification. See DATASETS.md and
MODEL_CARD.md for collection-bias findings, scope, split and scoring details.

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Test rows |
|---|---:|---:|---:|---:|---:|---:|
| url | 87.89% | 86.79% | 84.67% | 85.71% | 9.69% | 52,312 |
| message | 98.71% | 98.77% | 94.12% | 96.39% | 0.26% | 931 |

The 95%+ accuracy/precision/recall figures were aspirational, not promised.
Any metric below 95% remains a documented target shortfall. Do not replace
these figures with the rejected formatting-biased experiment.

## Url model

Selected: `ensemble_url_logistic_url_gradient_boosting_0.5`; version `20261103T172614Z`.
Dataset/representation: HF raw URL compilation + UCI PhiUSIIL, formatting-neutral representation; Transport/www neutral lexical features + structure.

Train / validation / test: 233,033 / 49,223 / 52,312.
Test negatives: 29,859; positives: 22,453.
Raw binary cutoff: 0.500; display Dangerous boundary: 70.
ROC AUC: 0.9425. Training/test group overlap: 0.

| Actual / predicted | Negative | Positive |
|---|---:|---:|
| Negative | 26965 (TN) | 2894 (FP) |
| Positive | 3443 (FN) | 19010 (TP) |

Candidate models/thresholds were compared on validation F1; the full
candidate measurements are in `models/url-report.json`.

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
