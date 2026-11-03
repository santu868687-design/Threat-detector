# AI PhishGuard handoff

Checkpoint: 4 November 2026, about 01:35 IST. Local release 1.2.0.
Deadline: Thursday 5 November. Workspace: D:\threat detecter.
App: http://127.0.0.1:5000. Start it with start.cmd or README.md's command.

## Delivered build

Flask, SQLite, scikit-learn, vanilla HTML/CSS/JS and locally bundled Chart.js.
Multi-user login, private scan history/analytics, URL and English SMS spam/smishing
scans, pasted/CSV/TXT batches, CSV export, visible warning signs and model traces.
The Chrome/Edge MV3 source supports current-tab and pasted-link scans, recent URL
history, pairing/revocation, exceptions, pause, badges and after-navigation warnings.
The extension uses the same backend models/patterns, with one-minute revision
checks and cache invalidation. Unpacked extension code requires reload; backend
feature changes require a matching schema and server restart.

## Accepted models and limits

- URL 20261103T195827Z: structural gradient boosting + training-only sampled
  character TF-IDF/SGD. Test accuracy 91.22%, precision 90.82%, recall 88.11%,
  F1 89.45%, false-positive rate 6.50%. Domain-group train/validation/test:
  609,155 / 153,701 / 133,689. Validation F1 0.93055 versus v3 baseline 0.92865.
- Message 20261103T173731Z: calibrated SVM/NB ensemble. Accuracy 98.71%, precision
  98.77%, recall 94.12%, F1 96.39%; 931 grouped held-out messages.
- The 95% targets remain unmet. Results are internal historical-corpus research,
  not a future-blind benchmark or a safety guarantee. Never quote the rejected
  formatting-biased UCI-only 99% result as final performance.
- example.com remains a false warning in the Suspicious band (34.09). Common
  Google/GitHub/Microsoft roots are Safe in the inspected examples. These are
  development examples, not independent accuracy evidence. No hard Safe overrides.

The accepted URL model does NOT use Majestic ranks for prediction. The public
reference only groups diagnostic audit results. The popularity-assisted version
20261103T192738Z improved aggregate accuracy to 92.09% but reduced ranked-domain
phishing recall from 81.92% to 68.20% and increased unranked false-positive rate
from 10.79% to 18.23%; it was not retained as default. The subgroup-constrained blend
selected zero popularity weight on validation, so its 193749Z result was rejected.
The final TF-IDF model has ranked phishing recall 82.27% and unranked FPR 10.94%.
See EVALUATION.md, MODEL_CARD.md, EXPERIMENTS.md and BASELINE_COMPARISON.json.

## Verification

49 Python tests and 29 JavaScript tests passed; Ruff checks passed. Coverage
includes authentication/CSRF/ownership/export/bulk, pointer/checksum/schema and
policy reload, risk boundaries, version/revision races, frozen TF-IDF vocabulary,
streaming/legacy serialization, account/navigation races and hostile rendering.

Actual web QA includes login, URL/message scans, persisted history/charts/reports,
CSV upload (3 saved, 1 invalid row), details/traces, cross-tab logout and second-user
isolation. Final URL scan saved the accepted version and its correct limitations.
Desktop 1440px and mobile 390px were reviewed; no page horizontal overflow at
390px, with accessible sign-out. Current previews are artifacts/dashboard-preview.jpg,
artifacts/mobile-preview.jpg and artifacts/model-performance-preview.jpg. Temporary
viewport overrides were reset. Browser preview tab 1 is marked as a deliverable.

A compatible backend model pointer was also changed in the same running process;
its revision changed and a real API scan used the new model without restart.
Evidence is ignored instance/model-sync-verification.json. This verifies backend
hot loading, not native extension alarms or warning injection.

Automatic approval review rejected isolated Edge launch with --load-extension as
blocked by policy. Do not bypass it. Native Chrome/Edge installation, real worker
suspension/restart, SPA navigation, restricted pages and warning injection remain
unverified. Complete EXTENSION.md's manual checklist before claiming validated
native-browser support. Mocked Chrome APIs do not replace those checks.

## Bundle and repository

scripts/package_project.py builds artifacts/AI-PhishGuard.zip with the active models,
source, docs, licenses and manifest. scripts/verify_bundle.py checks isolated
extraction and actual model/API/assets behavior with socket connections disabled.
See artifacts/bundle-verification.json for the latest archive hash/result.
Accounts, tokens, database, raw datasets, venv and browser profiles are excluded.
The prior working bundle is artifacts/AI-PhishGuard-v3-baseline.zip.

Main baseline: 1b63f1b (initial 505a351). Implementation checkpoint: eb67594.
The final research/default-model checkpoint
is saved locally on main; use git status and git log -1 for its commit. No remote publishing occurred.
Versioned report files document accepted and rejected experiments. Model binaries
are ignored in Git and retained locally; the handoff ZIP includes active binaries.

## Runtime and overnight controls

Flask owned exec session 95245, PID 13796 at this checkpoint. Verify the listener
command and instance/server-info.json before stopping; never kill all Python.
No training job remains. Logs: instance/popularity-training.log, url-blend.log,
url-tfidf-training.log, and baseline-comparison.log.

Keep-awake helper PID 10276, with instance/awake.pid and awake-status.json. Windows
accepted system/display sleep prevention (active true, error 0), refreshed every
20 seconds. It started around 01:16 IST on 4 November with a 12-hour cap. Create
instance/stop-awake to release it. No power-plan changes. Disposable QA credentials
remain only in ignored instance/visual-*.json and must never be packaged.

The heartbeat phishguard-overnight-build-and-usage-guard is active. Last account
usage: 81% primary, 21% weekly around 01:37 IST. The guard was switched and verified
ACTIVE at three-minute intervals after crossing 80%. At 95%, stop new work,
finish/checkpoint docs, pause the
heartbeat, release awake, and request shutdown.exe /s /t 0 without /f. A nonzero
Windows timeout implies forced closure. Do not discard unsaved applications;
report any policy block. No shutdown has been issued before the threshold.
After build completion the heartbeat continues usage/awake monitoring without
manufacturing more coding work or spending usage merely to reach the threshold.

## Next session

1. Run the app and review the working dashboard with your own account.
2. Complete native Chrome/Edge installation and end-to-end checks with the user.
3. Discuss the unmet metric targets using actual reports and subgroup errors;
   improving research results requires more representative independent data, not
   fabricated claims or tuning against the same final test partition.
4. Prepare any requested college report/slides from these maintained Markdown docs.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
.\.venv\Scripts\ruff.exe check app ml scripts tests
.\.venv\Scripts\python.exe scripts/write_evaluation.py
.\.venv\Scripts\python.exe scripts/audit_examples.py
.\.venv\Scripts\python.exe scripts/package_project.py
.\.venv\Scripts\python.exe scripts/verify_bundle.py
```
