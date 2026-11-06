# AI PhishGuard presentation guide

## Two-minute technical walkthrough

1. **System.** “The dashboard and browser extension call the same Flask
   API. I’ll follow one URL scan from the browser to the verdict and the
   saved history entry.”
2. **Algorithm.** “We validate the URL and extract two kinds of features.
   Structural features describe the address, including its hostname, path,
   and query. Character TF-IDF gives weight to short character patterns that
   are distinctive in the training data. A gradient-boosted model scores the
   structural features, and a linear model trained with SGD scores the text
   features. We combine their outputs to get the base verdict.”
3. **Risk decision.** “We map the combined output to a 0–100 risk index.
   For example, a base output of 0.40 maps to 50, which is Suspicious. If
   the base verdict is Safe, a separate classifier checks for additional
   evidence. Its output must reach 0.87 to raise the verdict to Suspicious
   at 30. The API returns the verdict, warning signs, and model revision.”
4. **Implementation.** “In the Level 2 DFD, process 1.3 validates, scores,
   and explains the URL. Process 1.4 saves the result and responds. The
   extension displays model warnings and blocks confirmed URLs by default.
   If navigation needs a retry, it reuses the same request ID.”
5. **Database.** “SQLite runs locally and PostgreSQL runs on Render.
   In the ER diagram, a user can own many tokens and scans, and each
   scan can have at most one warning report. The unique combination of
   user ID and request ID keeps a retry from adding a duplicate scan.
   Each user sees only their own history.”

**Demo cue.** Open the controlled URL in the paired browser, point out the
verdict and the ten-second **Continue anyway** countdown, then show the saved
entry in the dashboard history.

## Architecture

The HTML, CSS, and JavaScript dashboard and the paired Manifest V3 extension
call the same Flask API. Chart.js displays account-scoped scan statistics.
The extension uses a revocable pairing token. Dashboard writes use a signed-in
session and CSRF protection.

## Detection algorithms

| Component | Active implementation |
|---|---|
| URL classifier | A validation-selected ensemble of structural gradient boosting and a character TF-IDF linear classifier trained with stochastic gradient descent (SGD). Inputs include URL character patterns and structure such as the hostname, path, and query. |
| Supplemental URL classifier | A separate Kaggle-trained SGD logistic classifier uses hashed URL features. It runs when the base verdict is Safe. At an output of 0.87 or above, it raises the verdict to Suspicious at 30/100. |
| English message classifier | A word and character TF-IDF ensemble combines a calibrated linear support vector classifier with Complement Naive Bayes. It detects spam and smishing patterns in English SMS-style text. |

The base cutoff is 0.50. The risk index maps model outputs of 0, 0.30, 0.50,
and 1 to scores of 0, 30, 70, and 100 by linear interpolation. The display
bands are Safe below 30, Suspicious from 30 to below 70, and Dangerous from
70 upward. The index measures model-based risk. It does not estimate the
probability that visiting a site is safe.

The Level 2 DFD expands process 1.3 for URLs. Flask validates the HTTP(S)
address, loads the active model and policy, scores the URL, checks supplemental
evidence when applicable, and returns the verdict with observed flags and
revision metadata. Inference uses the URL string without opening the destination.
Invalid inputs and unavailable inference return an API error.

## Database

SQLite stores local data. The Render configuration uses PostgreSQL. The core
tables are `users`, `extension_tokens`, `scans`, and `warning_reports`.
Each user can own many tokens and scans. Each scan can have one warning report.
The database stores token hashes, and the API filters history by account.
`UNIQUE(user_id, request_id)` lets the extension retry a scan without creating
duplicate history. `UNIQUE(scan_id)` enforces the report limit.

## Browser protection

The extension scans supported top-level visits. If the tab still reports its
previous address, it retries after navigation completes using the same request
ID. Model verdicts appear in the badge and popup. Confirmed exact URLs are
blocked by default. In the optional Dangerous mode, a model interstitial
unlocks **Continue anyway** after ten seconds. A protection revision invalidates
cached verdicts so the worker can use updated models and rules.

## Code map and demo

| File | What to show |
|---|---|
| `app/__init__.py` | Paired and signed-in API requests, scan persistence, and history |
| `app/detection.py` | URL validation, risk mapping, and supplemental warning rule |
| `app/features.py` and `app/model_types.py` | URL feature extraction and model wrappers |
| `app/db.py` | SQLite and PostgreSQL schema and constraints |
| `extension/background.js` | Profile sync, navigation retry, and interstitial |

Start Flask with `.\.venv\Scripts\python.exe run.py`, sign in, and pair the
updated extension. Use `https://example.org/secure/login/verify-account` as the
controlled warning demo. The release API returned Dangerous at 94.18/100.
Show the timer and the single saved entry in history.

The combined Kaggle warning policy reached 83.69% accuracy, 67.22% precision,
and 82.08% recall on the 35,000-row grouped holdout. The benign false-positive
rate was 15.67%. The 95% target remains unmet. See
[external URL evaluation](docs/EXTERNAL_URL_EVALUATION.md) for the protocol
and separate paired API replay results.
