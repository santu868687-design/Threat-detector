# Detection experiments

Internal development results, 3 November 2026. Several test sets were inspected
across revisions; these are research checkpoints rather than a blinded external
benchmark. Candidate selection inside each run uses validation F1.

## URL checkpoints

| Configuration | Test accuracy | Precision | Recall | Interpretation |
|---|---:|---:|---:|---|
| UCI raw formatting | 99.80% | 99.94% | 99.67% | Rejected: every legitimate example used HTTPS+www; ordinary URLs failed |
| HF raw URL sample | 95.23% | 97.20% | 92.86% | Rejected for poor ordinary bare-root behavior |
| Combined, format-neutral lexical/structure | 86.12% | 84.22% | 83.27% | More realistic source mix; convergence warning observed |
| Bounded structure + richer lexical features | 87.52% | 86.12% | 84.53% | Converged, but ordinary-root false positives remained |
| Equal-weight lexical/structural ensemble | 87.89% | 86.79% | 84.67% | Working baseline, version 20261103T172614Z |

Rows use different source compositions before the combined baseline and are not
direct paired comparisons. Removing a data-collection shortcut lowered the apparent
score. That change exposed the challenge instead of proving that detection had
become less useful. Clean-looking phishing root URLs can require evidence beyond
the string, which this local model does not collect.

## Feature schema v3 experiment

In progress on improve-url-features. Adds destination TLD/file-extension categories,
hostname entropy/digit/label statistics, embedded-URL indicators and curated service-
identity/impersonation cues. Categorical vocabularies fit on training data only.

The curated roots describe common service identities and inform learned features.
Every verdict still comes from the classifier output and validation-selected cutoff.
Hosted content, compromised pages, redirects and new impersonations can defeat
such cues. A service-root match is not a content assessment or safety guarantee.
Transport/www canonicalization remains shared by training and inference.

Retain the baseline checkpoint and compare validation and qualitative behavior
before accepting this revision. Record the actual result when it completes.

## Message checkpoints

| Configuration | Test accuracy | Precision | Recall | Scope |
|---|---:|---:|---:|---|
| UCI logistic model | 98.83% | 97.85% | 92.86% | SMS spam |
| UCI calibrated SVM | 98.96% | 100.00% | 91.84% | SMS spam; selected on validation |
| Combined SVM/NB ensemble | 98.71% | 98.77% | 94.12% | UCI spam + labeled SMS smishing |

The expanded message corpus includes phishing labels and more test positives.
Its 931-row test set differs from the earlier 771-row set, so the percentages are
not a controlled model-only comparison. Detailed counts and confusion matrices
are retained in versioned JSON reports. Recall remains below the aspirational 95%.

## Completed v3 and full-corpus checkpoints

The v3 sample model measured 88.07% accuracy, 87.99% precision and 83.62% recall.
Its ordinary service-root behavior improved. The full-corpus, memory-bounded run
measured 91.18% accuracy, 91.01% precision and 87.77% recall on 133,689 grouped test
rows. It used 609,155 training and 153,701 validation rows. This is a different
source composition/split from the smaller sample, so it is not a paired comparison.

Known errors are recorded in QUALITATIVE_AUDIT.md. The full model still flags
example.com too strongly. The 95% targets remain unmet. A public offline popularity
reference is the next experiment; its assisted results must be labeled separately
from this URL-text/identity baseline and retain source-bias/temporal limitations.

## Completed offline-popularity experiment

URL model 20261103T192738Z uses the same full-corpus split and validation-selection
procedure, with frozen Majestic Million rank features embedded in the model. Test
accuracy is 92.09%, precision 91.75%, recall 89.29%, F1 90.50%, and false-positive
rate 5.86%. The earlier example.com false positive is resolved in the inspected
examples; these are development examples, not independent accuracy evidence.

Ranked-domain phishing recall is only 68.20%, despite 95.23% overall accuracy in
that imbalanced subset. Unranked-domain false-positive rate is 18.23%. These are
material limits, not secondary footnotes. The 95% target remains unmet overall.
Current popularity on older labels can encode temporal/source bias. Read the
subgroup counts/confusion matrices in the versioned report and EVALUATION.md.
No domain is given an unconditional Safe override.

## Final default: training-only TF-IDF

The subgroup-constrained blend of v3 and the rank-assisted model selected zero
popularity weight on validation, so it was not retained. The follow-up TF-IDF run
uses a frozen vocabulary/IDF fitted on 60,000 training URLs and incremental
training on all 609,155 training rows. The selected structural/TF-IDF average
has validation F1 0.93055 (v3 hashing average 0.92865).

Accepted version 20261103T195827Z: test accuracy 91.22%, precision 90.82%, recall
88.11%, F1 89.45%, false-positive rate 6.50%. Ranked-domain phishing recall is
82.27%, and unranked-domain false-positive rate is 10.94%. These remain material
limits. Popularity is only used to group the audit, not to predict a score.
example.com is still incorrectly placed in the Suspicious review band (34.09),
although it is no longer Dangerous. The metric targets remain unmet.

All these experiments were inspected during development. Treat them as internal
historical-corpus research, not external or future-blind validation.
