# Datasets and provenance

The v4 URL experiment additionally uses the public Majestic Million offline
popularity snapshot, attributed to Majestic under CC BY 3.0. See POPULARITY.md
for caching, embedded inference, reproducibility and temporal-bias limitations.
It provides context features, never safety labels. Exact source/date/hash is in
data/sources.json and the URL model report.
The accepted TF-IDF model uses it only for diagnostic subgroup reporting, not as
a prediction input; the popularity-assisted experiment was not retained as default.

Raw files remain in ignored `data/raw`. `data/sources.json` records download URLs,
timestamps, SHA-256 archive/file checksums, and the pinned HF revision. Download
tools do not visit dataset URLs or execute remote dataset Python code.

## URL data

- [PhiUSIIL, UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website+dataset),
  Arvind Prasad and Shalini Chandra (2024), CC BY 4.0. UCI identifies 235,795 rows;
  label 1 is legitimate and label 0 is phishing. Only raw URL/label fields are used.
  Webpage-derived columns are deliberately excluded.
- [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset),
  `urls.json`, repository commit `55caf9af01ae498d68ff44886ff69a4b165eb54b`.
  Dataset card declares Apache-2.0 and links its upstream compilation sources.
  This file contains 835,697 raw text/label rows; 1 means phishing, 0 benign.
  The aggregate license does not independently establish every upstream source's
  rights; preserve the source card/links when redistributing data.

The training command samples up to 240,000 HF records and 100,000 UCI records by
class before combining, validating inputs, canonical deduplication and removal of
conflicting labels. Reported split sizes are after these operations. Domains are
grouped before the approximately 70/15/15 train/validation/test split. The offline
suffix approximation is conservative for many hosted sites but is not a full
public-suffix parser. No temporal or external-source blind holdout is available.

## Collection-bias audit

An initial UCI-only experiment produced 99%+ held-out scores but flagged ordinary
URLs. Inspection of all rows found every legitimate URL used `https://www...`.
The model had learned collection formatting, not reliable threat evidence. An
HF-only revision also mishandled some bare roots. These experiments are rejected
as final evidence of high real-world accuracy.

The combined representation removes scheme/www shortcuts from lexical/numeric
model features. HTTP, userinfo and other visible details can still appear as
separate observations in the UI. Performance after removing shortcuts is lower;
see current EVALUATION.md. Root-domain false positives and clean-looking phishing
URLs remain important limitations. We do not fetch page content to resolve them.

## Message data

[SMS Spam Collection, UCI dataset 228](https://archive.ics.uci.edu/dataset/228/sms+spam+collection),
Tiago A. Almeida and José María Gómez Hidalgo; UCI lists CC BY 4.0. Lines contain
ham/spam labels and English-oriented SMS text. Spam maps to positive.
Exact normalized duplicates/conflicts are removed; template groups normalize URLs,
digit runs, case and whitespace before splitting. This heuristic reduces template
overlap but does not prove all paraphrases are independent.

SMS spam is a proxy for suspicious messages, not a dataset of every scam type.
Do not claim validated Hindi/Hinglish, email-header, attachment or financial-fraud
classification. Training and final metrics must disclose that scope.

## Additional smishing corpus

[SMS Phishing Dataset, Mendeley Data v1](https://data.mendeley.com/datasets/f45bkkt8pr/1),
Sandhya Mishra and Devpriya Soni (2022), DOI 10.17632/f45bkkt8pr.1, CC BY 4.0.
The authors identify 5,971 messages: 4,844 ham, 489 spam and 638 smishing. Only
LABEL and TEXT are used; provided URL/EMAIL/PHONE features and Python scripts are
not executed or used as model inputs. Both spam and smishing map to positive.
The pinned archive checksum and file URL are in data/sources.json.

This corpus overlaps the UCI collection. The combined loader deduplicates normalized
text, removes conflicting labels, and groups templates after Unicode normalization,
URL/digit replacement and punctuation/whitespace removal. Related templates cannot
cross the group split. Approximate grouping is not a guarantee against all paraphrase
or OCR overlap. The combined model now covers labeled SMS phishing as well as spam;
it still does not establish universal scam recognition.
