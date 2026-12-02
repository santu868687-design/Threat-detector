# AI PhishGuard

A local college project for investigating phishing URLs and suspicious English
messages. Includes a Flask dashboard and a Chrome, Edge and Firefox Manifest V3 extension.

For hosted use, follow the [Render deployment guide](docs/RENDER.md).
For Firefox Android, follow the [extension signing and phone setup guide](docs/EXTENSION.md).
The follow-up model comparison is recorded in the [95% target experiment](docs/TARGET_EXPERIMENT.md).
The broader URL warning benchmark and provider replay are recorded in
the [external URL evaluation](docs/EXTERNAL_URL_EVALUATION.md).

See [message verification, reviewed blocks and warning reports](docs/PROTECTION_FEATURES.md) for setup and demo cases.
Use [Administration](docs/ADMIN.md) to manage browser blocking, confirmed URL
rules, warning reports, and account data.

Backend 1.8.0 / extension 1.7.0 add [credential-page impersonation signals and
automatic threat-feed refresh](docs/PAGE_IDENTITY.md). Read the [verification
results and limits](docs/PAGE_IDENTITY_EVALUATION.md); this addition does not
establish 95% combined precision and recall. Reload/install the new extension
to collect the new page evidence.

## Features

- URL and message analysis with a 0–100 risk index and Safe/Suspicious/Dangerous status.
- Observed warning signs and model feature contributions for supported linear models.
- Registration/login, private per-user history, deletion, filters and CSV export.
- Bulk URL analysis from pasted lines or UTF-8 CSV/TXT files.
- User-scoped Chart.js analytics and an actual model-evaluation dashboard.
- Extension popup, automatic URL scans, full-page blocking, site exceptions,
  revocable account pairing, and backend model/policy synchronization.

## Quick start on this computer

From PowerShell in `D:\threat detecter`:

```powershell
.\.venv\Scripts\python.exe run.py
```

Open http://127.0.0.1:5000 and create your own local account. No default password
or external account is required. The handoff ZIP includes the active trained
models; a source-only checkout needs the training steps below before scans work.
If the terminal says the port is occupied, check whether the app is already running.

## Clean installation

For the handoff ZIP, install the dependencies and run the app; no dataset download
or retraining is required. The longer workflow below reproduces a source checkout.

Python 3.14 is the interpreter used for this build. See the exact dependency
snapshot in `requirements-lock.txt`. The runtime does not require Node.js; Node
is used for JavaScript syntax and worker tests.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m ml.download_data
.\.venv\Scripts\python.exe -m ml.download_url_corpus
.\.venv\Scripts\python.exe -m ml.download_smishing
.\.venv\Scripts\python.exe -m ml.download_popularity
.\.venv\Scripts\python.exe -m ml.train --kind url --max-urls 0 --url-mode tfidf-streaming
.\.venv\Scripts\python.exe -m ml.train --kind message
.\.venv\Scripts\python.exe run.py
```

Dataset downloads and dependency installation require internet access. Inference
works offline after dependencies, model artifacts, and bundled assets are present.
Do not execute remote dataset loader scripts. Download tools read data files only.

## Browser extension

1. Open `chrome://extensions` or `edge://extensions` yourself.
2. Enable Developer mode, select **Load unpacked**, and choose this project's
   `extension` folder.
3. Open the extension popup and copy its extension ID.
4. In the web dashboard's **Browser extension** page, enter the ID and generate a
   token. Paste that token into the popup and select **Connect**.
5. Visit an HTTP/HTTPS page or select **Scan current website**. Keep Flask running.

Use an independent token for each browser/account connection. Signing out of the
web app does not revoke an extension token; revoke it explicitly in the dashboard.

## Automatic protection updates

Every scan uses the backend's current models. The extension polls locally every
minute and refreshes hosted profiles during use. New model pointers,
thresholds, release metadata, or threat patterns change the revision and invalidate
cached results. Model artifacts switch through atomic pointer files.

Extension JavaScript/permissions do not update through this API. For an unpacked
extension, reload it after code changes. Backend code or feature-extractor changes
require a Flask restart; compatible model/pattern updates do not.

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
node --check app/static/app.js
node --check extension/background.js
```

Training generates machine-readable evaluation reports under `models`. See
`docs/EVALUATION.md` for the accepted results and limitations; do not quote rejected
experimental scores as final performance.

## Documentation map

- [Architecture](architecture.md) — components, flow and actual source structure.
- [Project plan](PROJECT_PLAN.md) — confirmed scope and deadline.
- [Setup](docs/SETUP.md), [API](docs/API.md), [database](docs/DATABASE.md).
- [Datasets](docs/DATASETS.md), [model card](docs/MODEL_CARD.md), [evaluation](docs/EVALUATION.md).
- [Extension](docs/EXTENSION.md), [synchronization](docs/SYNCHRONIZATION.md).
- [Privacy](docs/PRIVACY.md), [testing](docs/TESTING.md), [maintenance](docs/MAINTENANCE.md).
- [Demo](docs/DEMO.md), [handoff](docs/HANDOFF.md).
- [Requirement verification](docs/ACCEPTANCE.md), [offline popularity context](docs/POPULARITY.md).

## Limits

This is a local research/demo application, not a deployed security product. URL
analysis uses URL-derived features. The accepted TF-IDF model does not use domain
popularity for prediction; the public reference only groups evaluation results.
It does not fetch webpages, follow redirects, check live reputation or inspect
downloads. Historical dataset metrics do not guarantee performance on new threats.
The message model is evaluated on English SMS spam/smishing, not every scam category. A Safe
result means low detected risk, not proof of legitimacy. Warnings appear after
navigation. Direct downloads can start without a page committing, so use the
extension's pasted-link scanner to assess an unfamiliar download URL before
opening it.
