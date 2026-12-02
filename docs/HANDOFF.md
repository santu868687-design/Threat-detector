# AI PhishGuard handoff

Latest status: see **Current follow-up — 2 December 2026** at the end of this file.

Shutdown checkpoint: 4 November 2026, about 02:44 IST. Local release 1.2.0.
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

## Runtime and overnight shutdown checkpoint

The account reached 95% primary usage (23% weekly) at 21:13 UTC on 3 November,
02:43 IST on 4 November. No new development work was started at the threshold.
All implementation, model results, tests, known limits and next steps above remain
saved. Implementation commit eb67594 and handoff commit533d332 are on main.

Before shutdown the Flask listener was PID13796, owned exec session95245,
command recorded in instance/server-info.json. No training jobs remain. Source,
models, SQLite and local secrets remain on disk; the ZIP excludes personal data.
Existing logs are in instance; restart the app with start.cmd next session.

The keep-awake helper was released using instance/stop-awake. Its status confirmed
active false/error0 at21:14:18 UTC, and its process/PID file were gone. The stop file
remains: remove it only if explicitly starting sleep prevention in a later session.
No permanent power-plan changes were made.

The three-minute heartbeat was paused, then deleted after its threshold-triggered
monitoring completed, preventing repeat shutdown requests. Windows shutdown will
be requested only after this checkpoint and the refreshed bundle are fully saved,
using shutdown.exe /s /t 0 without /f. A nonzero timeout would imply forced closure.
A successful command submission does not prove physical power-off: unsaved apps
can block a non-forced shutdown. Any command/policy rejection must be recorded
below; do not bypass it or discard unsaved user work.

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

## Follow-up release on 4 November 2026

App 1.3.0 and extension 1.2.0 add full-page URL blocking, Render configuration,
and a responsive Firefox Android build. See RENDER.md and EXTENSION.md for
setup. The local PostgreSQL smoke test exercised hosted login, secure cookies,
Firefox pairing, retry deduplication, analytics, export and restart persistence.
The hosted service still needs its first deployment and live cold-start check.

The unsigned Firefox ZIP is ready for Mozilla unlisted signing. Its web-ext
lint reported zero errors, warnings or notices. The warning and popup layouts
fit a 360 px viewport. Native Android installation and extension blocking
remain device checks.

The follow-up 95% experiment retained both released models. The protocol and
results are in TARGET_EXPERIMENT.md and TARGET_EXPERIMENT.json.

## Detection follow-up on 5 November 2026

App 1.4.1 adds the versioned supplemental URL model. Extension 1.3.1 retries
after navigation completion if the tab still held the previous URL at commit.
The retry uses the same history request ID. The popup now keeps the current
page's error visible after the protection profile recovers and explains missing
server host access.

The paired API produced 397 verdicts and rejected three malformed Kaggle inputs.
It warned on 76 of 99 valid phishing samples and 9 of 10 public URLhaus records.
The separate 35,000-row historical holdout produced 83.69% accuracy, 67.22%
precision, 82.08% recall and a 15.67% benign false-positive rate at the warning
threshold. See EXTERNAL_URL_EVALUATION.md for counts, provenance and limitations.

56 Python and 37 JavaScript tests passed. Firefox packaging lint had zero
errors, warnings and notices. The worker connected to actual loopback Flask in a
browser API harness. A reserved-domain demo URL returned Dangerous at 94.18,
triggered the block after retry, and enforced the 10-second override. Two API
calls created one history row. Native browser and hosted device retests are
pending. Refresh the backend for the new model, update the extension, and use
the safe demonstration in DEMO.md.

## Current follow-up — 2 December 2026

Backend 1.8.0 / extension 1.7.0 implements versioned credential-page identity
evidence and automatic OpenPhish refresh during active use. See PAGE_IDENTITY.md
and PAGE_IDENTITY_EVALUATION.md before interpreting results. Existing URL/page
models are unchanged. The 95% combined precision/recall goal remains unproven.

Verification: 92 Python tests, 50 JavaScript tests, eight controlled native Edge
extraction cases passed; release models load; unsigned Firefox package rebuilt.
Live OpenPhish download imported 300 records into an isolated temporary database;
three exact sample lookups matched Dangerous without visiting targets. Static
rule-only CompPhish audit: TP22/FP0/FN7164/TN8054; this is narrow extra coverage,
not a general detector. No native installed-extension Render/mobile test yet.

Next session: deploy backend from Git, install/reload extension 1.7.0 (Firefox
requires signing for ordinary installation), pair and verify native navigation
against controlled pages. Check Administration > URL reputation snapshots for
refresh status. Default confirmed-only mode blocks exact threats; unconfirmed
scores above70 show the modal. Use Dangerous mode only when its extra blocking
is intended. PHISHGUARD_AUTO_REPUTATION=0 disables feed downloads.

Re-run commands: `.\.venv\Scripts\python.exe -m pytest -q`,
`node --test tests/*.test.cjs`,
`.\.venv\Scripts\python.exe -m scripts.check_release_models`.
No new application server or keep-awake process was started by this follow-up.
Browser and evaluation child processes completed; generated outputs remain in
ignored instance/artifacts. Personal Report/ and VoxBox PPT files are unstaged.
