# Windows setup

## Prerequisites

- Python 3.14 with pip and venv. This host's direct Python command reports 3.14.7.
- Chrome or Edge for the extension.
- Node.js only for the optional JavaScript tests; Git/VS Code for development.
- Internet for dependency/data download; no API key or paid service is required.

Use the explicit virtual-environment interpreter in commands. This machine's
`py` launcher reported a different patch version, so relying on it can select a
different Python installation.

## Prepare

```powershell
Set-Location -LiteralPath 'D:\threat detecter'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m ml.download_data
.\.venv\Scripts\python.exe -m ml.download_url_corpus
.\.venv\Scripts\python.exe -m ml.download_smishing
.\.venv\Scripts\python.exe -m ml.download_popularity
.\.venv\Scripts\python.exe -m ml.train --kind url --max-urls 0 --url-mode tfidf-streaming
.\.venv\Scripts\python.exe -m ml.train --kind message
```

Training can take several minutes and uses substantial memory for URL n-grams.
`--max-urls` controls the HF sample before combining it with the UCI sample.
Changing that value changes evaluation and requires a newly documented report.
Training artifacts and downloaded raw data are ignored by Git. Keep them in a
local handoff bundle or regenerate them with the recorded sources/checksums.

## Run and stop

```powershell
.\.venv\Scripts\python.exe run.py
```

Visit http://127.0.0.1:5000. Register with a 3–32 character username and a
10–128 character password. Press Ctrl+C in the owning terminal to stop Flask.
The server binds only to loopback; do not expose this demo using `0.0.0.0`.

First startup creates `instance/secret.key` and the SQLite schema. Keep the key
stable to preserve web sessions. Protect the `instance` directory with your
Windows account. Do not put it into Git or a public assignment upload.

After setup, double-click `start.cmd` for the same local run command. In VS Code,
the checked-in `.vscode` configuration selects the virtual environment and adds
an F5 launch configuration for run.py; the Python/debugger extensions must be
available in VS Code. Example bulk inputs are under `data/examples`.

## Offline demonstration

Start once and verify both models are ready. Chart.js and styling are bundled
under `app/static`; no CDN is used at runtime. The extension requires the local
server but not an external detection service. Actual visited websites may still
require an internet connection; manual URL analysis does not open them.

## Common issues

- **Connection refused:** start `run.py`; check that port 5000 is free.
- **Model unavailable:** download data, train models, then restart after backend
  feature-extractor code changes. Check the model pointer and checksum.
- **Extension unpaired/revoked:** generate a new token for its exact ID.
- **Session expired:** refresh the dashboard to obtain a current CSRF token.
- **CSV errors:** save as UTF-8; use a `url` column for multi-column files.
- **Unavailable internal page:** `chrome://`, `edge://`, and restricted pages are
  outside the current-tab scanner's scope.
