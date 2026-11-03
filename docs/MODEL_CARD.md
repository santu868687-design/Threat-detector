# Model card

Purpose: local college demonstration of URL phishing and English message-risk
analysis. This is an experimental decision aid, not an autonomous security control.
See EVALUATION.md and the active JSON reports for current measured performance.

## Pipelines

URL candidates use canonical raw URL character n-grams, word n-grams, and numeric
structure features with a logistic classifier, compared with structural gradient
boosting. Canonicalization removes scheme/www collection shortcuts consistently at
training and inference. Numeric features are log transformed, standardized and
bounded in the richer linear pipeline. Shared custom feature code lives in app/.

Message candidates use word/character TF-IDF with logistic regression, calibrated
linear SVM, and Complement Naive Bayes. Fixed-weight probability averages can also
be compared on validation data. The winner and operating cutoff are selected by
validation F1, breaking threshold ties by precision. Models are not selected by
final test scores. Calibration inside the SVM uses training data only.

Feature extraction/vectorizer fitting uses the training partition; validation is
used for candidate/threshold selection. The final report evaluates the selected
pipeline on grouped test examples. Several dataset/model revisions were explored
during development, so these are internal research results, not a blinded external
benchmark. See DATASETS.md for source and split limitations.

The v4 popularity-assisted experiment embeds a frozen Majestic Million domain/rank
dictionary inside the URL model. Domain presence and log rank are learned numeric inputs;
they never bypass classification or force a Safe status. Popular hosting services
can carry malicious paths. Missing rank is not a malicious label. Exact host/root
lookups run locally without transmitting the URL. The source date/hash is recorded
in the model report. Contemporary popularity on older labels creates temporal and
collection bias; ranked/unranked subset metrics are included in the report.
Do not describe these assisted results as URL-text-only or future-blind results.

The `tfidf-streaming` experiment instead learns character TF-IDF from a seeded
sample of up to 60,000 training URLs (160,000 vocabulary limit), freezes vocabulary
and IDF, and trains SGD incrementally on the full training partition. Popularity
is not an input in this mode; the reference only defines diagnostic report groups.
Vectorizer fitting never sees validation or test strings. The active report names
the accepted mode; these experiments do not constitute fresh external evaluation.

The accepted URL model is 20261103T195827Z, a validation-selected average of
structural gradient boosting and the fine TF-IDF/SGD learner. Validation F1 was
0.93055 versus 0.92865 for the earlier hashing ensemble. Held-out accuracy 91.22%,
precision 90.82% and recall 88.11% remain below the aspirational 95% targets. Popularity
is used only for diagnostic grouping. The rank-assisted model was not retained
as default because its subgroup tradeoffs were substantial; see EXPERIMENTS.md.

## Risk-index policy v1

Let `p` be the positive model output and `t` the validation-selected binary cutoff.
The displayed risk index uses a monotonic piecewise-linear mapping:

| Model output | Display risk |
|---|---|
| 0 | 0 |
| 0.6 × t | 30 |
| t | 70 |
| 1 | 100 |

Interpolate between these anchors. Values below a boundary are capped below the
rounded boundary to keep display/status consistent. Safe is below 30; Suspicious
is 30 to below 70; Dangerous is 70 or greater. “Suspicious” is a review band, not a
separately trained ground-truth class. Binary evaluation uses `p >= t`, equivalent
to the Dangerous boundary. Warning signs do not add arbitrary score points.

The risk index is not calibrated probability or a certainty estimate. The API
retains raw model output, cutoff metadata, model/policy versions and revision.

## Explainability

Observed warning signs are transparent structural/language checks from the
versioned policy. They are not evidence that a URL/message is malicious on their
own. Supported linear pipelines also expose positive feature contributions to
log-odds. These contributions are correlated model effects, not causal proofs.
Calibrated SVM and averaged ensembles currently show observations rather than
invented linear attributions. Gradient models likewise do not expose unsupported
per-input attributions.
Ensemble results also include a decision trace: component outputs, fixed weights
and their weighted contributions. The advanced details show how the combined
model output was obtained, without claiming those values are calibrated risk.

## Limitations and appropriate use

- URL text cannot establish actual webpage behavior or detect every compromised
  legitimate site, redirect, malware payload or social-engineering attack.
- New domains, languages, shorteners, hosted content and changed campaigns may
  differ substantially from training data. False positives and negatives occur.
- English SMS spam/smishing results do not validate broad scam recognition.
- Stored results preserve the original model version and are not rescored silently.
- Users should verify senders/destinations independently before sensitive actions.

Joblib artifacts must come only from this trusted training process. Checksums
detect accidental mismatch, not the safety of arbitrary external pickle files.

## Large-corpus URL mode and identity cues

The active large-corpus experiment uses scikit-learn HashingVectorizer and feature
hashing with incrementally fitted numeric scaling and SGD logistic loss. It processes
small batches rather than building one huge sparse matrix. A categorical gradient
boosting candidate and fixed-weight averages are selected on validation F1.

Feature schema v3 adds TLD/file-extension categories, hostname statistics, embedded
URLs, curated service-root/homepage hints and digit-substitution/brand-bait cues.
These are learned inputs. The classifier remains responsible for every output;
service identity is not evidence that hosted content or a path is harmless.
