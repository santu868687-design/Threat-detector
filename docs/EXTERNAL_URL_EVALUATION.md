# External URL warning evaluation

The supplemental classifier raised warning recall from **43.67% to 82.08%**
on a 35,000-row, domain-grouped Kaggle holdout. Benign false positives rose
from **13.87% to 15.67%**. The combined detector fell short of the proposed
95% accuracy, precision and recall targets on this benchmark.

## Data and procedure

- The requested Kaggle corpus contains 651,191 parsed rows across benign,
  defacement, phishing and malware. The direct download was unavailable in
  this run. Two public mirrors produced identical parsed rows in the same
  order. The evaluation used the Alwaz mirror, whose file SHA-256 is recorded
  in the [machine-readable result](EXTERNAL_URL_EVALUATION.json).
  [Kaggle listing](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset),
  [Alwaz mirror](https://github.com/Alwaz1143/Sys-NetSec),
  [second mirror](https://github.com/SyedIftikharZaidi/Malicious-And-Phishing-URL-Detection-using-ML).
- The evaluation validated the URL strings, deduplicated canonical model
  inputs and removed conflicting Kaggle labels before splitting. It sampled
  140,000 training, 30,000 validation and 35,000 test rows using seed 71 and
  disjoint domain groups. Grouping approximates registered domains using
  hostname suffixes and a small set of common multi-label suffixes. It does
  not use the full public suffix list. No supplemental training groups were
  observed in the test groups.
- Defacement, phishing and malware count as positive. Suspicious and Dangerous
  both count as warnings. The validation search chose the supplemental cutoff
  of 0.87 to maximize warning recall while allowing at most a two percentage
  point increase in benign false positives over the base model. The test set
  was evaluated after selecting the cutoff.
- Some Kaggle URLs also occur in the base model's HF and UCI source corpora.
  A separate 100-per-class diagnostic sample found exact canonical matches
  for 87 benign and 52 phishing rows, including inconsistent source labels.
  These matches were checked against the raw corpora. The split isolates
  supplemental training groups, but the comparison does not establish a
  source-independent or time-separated holdout for the base model.

## Test results

| Policy | Accuracy | Precision | Recall | Benign false-positive rate |
|---|---:|---:|---:|---:|
| Base warning | 74.19% | 55.22% | 43.67% | 13.87% |
| Combined warning | 83.69% | 67.22% | 82.08% | 15.67% |

| Label | Test rows | Base warnings | Combined warnings |
|---|---:|---:|---:|
| Benign | 25,152 | 3,488 | 3,942 |
| Defacement | 4,996 | 1,505 | 4,368 |
| Phishing | 3,816 | 1,810 | 2,720 |
| Malware | 1,036 | 986 | 995 |

The combined policy produced 3,782 additional true warnings and 454
additional benign warnings. The historical phishing-model results use a
different corpus, positive label definition and cutoff.
See [historical model evaluation](EVALUATION.md).

## Paired extension API replay

An initial baseline scan sampled 100 distinct URL strings per Kaggle class
with seed 42. The follow-up replay used the same inputs through Flask's
extension-token API with outbound connections disabled. It checked that
successful responses carried the extension source and current protection
revision, and that a retried request returned its existing scan ID. This
exercise tested the paired API path.

| Kaggle label | Valid inputs | Baseline warnings | Paired API warnings |
|---|---:|---:|---:|
| Benign | 98 | 26 | 27 |
| Defacement | 100 | 33 | 93 |
| Phishing | 99 | 49 | 76 |
| Malware | 100 | 93 | 95 |

Three URL strings failed validation. This diagnostic cohort is separate from
the grouped holdout, and some rows overlap the model source corpora.

## URLhaus and runtime behavior

Ten convenience-sampled public URLhaus metadata records covered malware
distribution links, including repeated campaign hosts. Both policies warned on
9 of 10. The initial baseline replay produced eight Dangerous, one Suspicious
and one Safe result. URLhaus bulk exports require an Auth-Key. The evaluation
used public record metadata and did not visit any destinations or download
payloads. This small sample cannot establish a general URLhaus detection rate.
[URLhaus API and submission policy](https://urlhaus.abuse.ch/api/),
[public metadata browse page](https://urlhaus.abuse.ch/browse/).

At runtime the backend evaluates the supplemental model only when the base URL
verdict is Safe. An output of 0.87 or higher sets a Suspicious verdict with
a risk score of 30 and a supplemental explanation. Existing Suspicious and
Dangerous verdicts retain their base scores. The protection profile includes
the supplemental version, artifact hash and cutoff in its revision metadata.
The extension uses this revision to invalidate cached results. Inference uses
URL text only and performs no live URLhaus lookup or page inspection.

## Reproduce

Place the Kaggle CSV in the ignored `data/raw` directory. For the optional
URLhaus comparison, create an ignored CSV with `record_id,url` columns using
the public record IDs in the machine-readable result. Then run the following
from the repository root with the project's Python environment.

```powershell
.venv/Scripts/python.exe -m ml.evaluate_external_urls data/raw/kaggle-alwaz.csv
.venv/Scripts/python.exe -m ml.evaluate_external_urls data/raw/kaggle-alwaz.csv --urlhaus-sample data/raw/urlhaus-public-sample.csv
```

The second command includes the optional URLhaus comparison. The command
writes aggregate evidence to `instance/external-url-evaluation.json`.
Raw provider data and URLs remain outside the tracked evaluation artifacts.
