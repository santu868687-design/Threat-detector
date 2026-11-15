# Layered URL risk evaluation

The URL scanner checks active exact-URL reputation rules first. For other URLs,
it combines the phishing model, supplemental threat model, and address signals
in a logistic regression layer. The warning and Dangerous thresholds were
selected on a development split. Dangerous also requires corroboration from
the phishing model. Confirmed exact rules take precedence over model scores.
The default extension policy blocks confirmed URLs and displays model warnings.

The displayed score is a risk index. The features come from the URL string.
The detector does not fetch pages or inspect files. The browser's existing
message-linked form guard operates separately.

## Historical holdout

The 35,000-row Kaggle holdout is the same comparison cohort as the
[earlier evaluation](EXTERNAL_URL_EVALUATION.md). The combiner fitted on
18,004 development rows. Another 11,996 rows from different domain groups
were used for thresholds. No development groups overlapped the holdout.
The underlying phishing model may share source data with Kaggle. The
benchmark is historical and covers phishing, defacement, and malware.

| Policy | Accuracy | Precision | Recall | Benign false-positive rate |
|---|---:|---:|---:|---:|
| Previous Suspicious or Dangerous | 83.69% | 67.22% | 82.08% | 15.67% |
| Layered Suspicious or Dangerous | 88.27% | 80.74% | 76.57% | 7.15% |
| Layered Dangerous only | 76.79% | 89.73% | 19.79% | 0.89% |

The layered warning threshold flagged 2,328 of 3,816 phishing URLs, 4,323 of
4,996 defacement URLs, and 890 of 1,036 malware URLs. The previous policy
flagged 2,720, 4,368, and 995 respectively. The stricter Dangerous tier
identifies a small subset, with other alerts available in the Suspicious tier.
The URL benchmark remains below the project's 95% target.

## Site checks

The site check used 40 legitimate URLs and representative paths from
government, banking, search, developer tools, media, shopping, and cloud
services. None scored 80 or higher under the final candidate, versus four
previously. Dangerous verdicts fell from five to two, and total warnings
fell from 16 to 13.

| Address | Previous risk index | Layered risk index |
|---|---:|---:|
| chatgpt.com/ | 84.93 | 19.09 |
| accounts.google.com/ | 3.98 | 14.89 |
| github.com/ | 0.44 | 11.23 |
| login.microsoftonline.com/ | 96.95 | 68.28 |
| docs.python.org/3/ | 30.00 | 69.99 |
| www.sbi.co.in/ | 63.87 | 79.43 |
| developers.cloudflare.com/ | 72.29 | 72.20 |

The real-world site list is a diagnostic sample. Two legitimate URLs still
scored Dangerous and some legitimate sites still received warnings.
In a separate ten-record historical URLhaus replay, the layered model warned
on eight records, compared with nine previously. These were text-only scans.
The application can match a verified malware URL through the exact-rule
layer regardless of which domain hosts it.

## Reproduce the historical comparison

```powershell
.\.venv\Scripts\python.exe -m ml.evaluate_url_risk instance/layer-validation.npz instance/layer-holdout.npz --corpus data/raw/kaggle-alwaz.csv --candidate instance/url-risk-candidate.json
```

The candidate file records the two model hashes, coefficients, and decision
thresholds. The deployed configuration, when installed, is
`config/url_risk.json`. Its contents participate in the protection revision so
the browser can discard cached results when the scoring policy changes.

## Exact URL reputation validation

The reputation layer stores hashes of complete URLs from expiring snapshots.
Operator-confirmed threats and threat feeds take priority over reviewed
legitimate URLs. Unmatched URLs continue through the layered model. Snapshot
matching uses the full address, including path and query. A shared host
therefore does not inherit a verdict from another path.

The local Flask bulk API evaluated 300 distinct OpenPhish Community Feed
records collected on 15 November 2026, ten historical URLhaus records, and
the 40 legitimate site URLs above. Outbound destination connections were
disabled. Neither threat sample was installed in the test database for this
run. The OpenPhish cohort is a current-source check relative to the older
historical benchmark. Prior training overlap was not independently audited.
[OpenPhish feed information](https://www.openphish.com/phishing_feeds.html)
· [URLhaus API](https://urlhaus.abuse.ch/api/)

| Cohort | Records | Warnings |
|---|---:|---:|
| OpenPhish phishing | 300 | 226 |
| Historical URLhaus malware | 10 | 8 |
| Legitimate site URLs | 40 | 13 |

With Suspicious or Dangerous counted as a warning, the combined check yielded
234 true positives, 13 false positives, 76 false negatives and 27 true
negatives. Precision was **94.74%**, recall **75.48%** and accuracy **74.57%**.
The sample is threat-heavy, which affects precision, so these figures do not
estimate everyday browsing performance. Both precision and recall must reach
95% on an independent evaluation to pass the requested release gate.

A separate mechanism replay imported the 300 OpenPhish records. All 300
matched, and none of the 50 other addresses matched that snapshot. The replay
checks lookup correctness. The 300 imported URLs are excluded from any claim
about detecting unseen threats. The downloaded source SHA-256 was
`65b586eb738f220c118406c3ec09823c5f6d07c937ab3aeee6de4ba88baf20d7`.

## Additional URL-only experiments

The historical and recent-source results diverged. Each model's threshold was
selected on development data. This table reports precision and recall at that
fixed threshold. The recent check contains 300 phishing URLs, ten historical
malware URLs and 40 legitimate addresses.

| Candidate | Historical Kaggle precision / recall | Recent-check precision / recall | Recent benign false warnings |
|---|---:|---:|---:|
| Layered URL policy | 80.74% / 76.57% | 94.74% / 75.48% | 13 / 40 |
| Additional structural and character model | 84.49% / 93.51% | 87.61% / 61.61% | 27 / 40 |
| Model trained on the 2025 URL-Phish source | 22.51% / 41.93% | 96.35% / 93.55% | 11 / 40 |
| Mixed-source model | 93.21% / 79.01% | 95.43% / 53.87% | 8 / 40 |

The 2025-trained model scored 91.12% precision and 91.85% recall on its
21,357-row domain-held-out source test. Its precision on the recent check
reflects that sample's high threat prevalence. The 11 false warnings on 40
legitimate URLs indicate a substantial false-alert rate. [URL-Phish dataset](https://data.mendeley.com/datasets/65z9twcx3r/1)

Evaluating every threshold on the prior layered model found a maximum of
77.84% for the lower of precision and recall on Kaggle and 91.29% on the
recent check. These are retrospective bounds on those samples and were
excluded from threshold selection.

## Browser evidence

Extension 1.5.0 can report two boolean observations about visible credential
forms and their destination. The API accepts them only from paired extensions.
A cross-site observation adds a warning reason while the verdict follows the
active scoring policy. Published generic external-form flags hurt precision
in CompPhish and did not validate promoting a verdict.

The experimental page model also accepts eight numeric features from the
visible top-level page. They describe forms, images, link totals, links grouped
by host, whether a title is missing or generic, and whether external scripts
are referenced. The worker keeps field values, target addresses, scripts and
page text on the device. Missing page evidence falls back to the URL policy.
Active exact URL threat rules retain precedence.

For the archival benchmark, the extractor parsed CompPhish HTML as inert data
and capped each capture at 2 MiB. It processed 8,054 benign and 7,186 phishing
captures. It skipped 100 benign and 18 phishing captures above the limit.
Browser counts can differ from static counts on malformed HTML or pages that
change after loading. The archive contains data from September 2024 through
August 2025 and cannot establish present-day browsing or malware accuracy.
[CompPhish v4](https://data.mendeley.com/datasets/fmbs4kp9wz/4)

### Domain-held-out archive results

The evaluation used 15,210 valid deduplicated records. The split contained
7,259 training rows, 4,730 validation rows, and 3,221 held-out rows. Thresholds
and model settings came from the training and validation splits. The held-out
split contains 1,176 phishing pages and 2,045 benign pages. The older URL
learners can have seen related domains in their original source corpora.

| Policy | Precision | Recall | Benign false-positive rate |
|---|---:|---:|---:|
| Layered URL policy | 52.30% | 82.31% | 43.18% |
| Archive-trained address model | 82.76% | 92.69% | 11.10% |
| Archive-trained address and page counts | 91.44% | 95.41% | 5.13% |
| Expanded address features and page counts | 94.81% | 96.34% | 3.03% |

The expanded model records 1,133 true warnings, 62 false warnings, 43 missed
phishing pages, and 1,983 correct clears. It achieved 96.74% accuracy.
Its precision falls 0.19 percentage points short of the release gate.
On the stricter 1,678-row subset with domain groups absent from the raw
source corpora of both older URL models, precision was 92.07%, recall was
94.36%, and the benign false-positive rate was 4.56%.

A separate browser check submitted feature counts from legitimate websites
through the paired Flask scan API. Fourteen of 20 selected pages yielded counts
in headless Edge with third-party resources blocked. On those 14, URL-only
scoring returned seven false warnings. The page model returned zero. This
small benign check measures integration and specific false alarms. The labeled
archive supplies the phishing cases.
The paired API also reproduced the expanded model's exact verdict and score
on 128 sampled held-out records, with 64 from each class.

### Reproduce or run locally

Extract the published archive and mapping workbook with the research Python
environment that includes `openpyxl`. The extractor reads ZIP members as data
and writes only the numeric features and original URL labels into the specified
ignored file.

```powershell
python -m ml.extract_comp_page_features instance/compphish-complete.zip instance/compphish-Mapping_File.xlsx instance/compphish-static-features.csv
.\.venv\Scripts\python.exe -m ml.evaluate_page_model instance/compphish-static-features.csv --output instance/url-page-expanded.json
```

The local experimental candidate is installed at
`models/url-page-expanded.joblib` with `models/url-page-current.json`.
The evaluator also generates both files beside its output path. To try the
candidate, start local Flask with the environment setting below, then reload
the unpacked extension and scan the current visible tab. Default scoring
continues to use the URL model. The Render build includes and verifies the
candidate. For a hosted trial, set `PHISHGUARD_EXPERIMENTAL_PAGE_MODEL=1` in
the Render service environment and reload extension 1.5.0. The candidate
remains opt-in pending both metrics meeting the release gate on representative
independent data.

```powershell
$env:PHISHGUARD_EXPERIMENTAL_PAGE_MODEL='1'
.\.venv\Scripts\python.exe run.py
```
