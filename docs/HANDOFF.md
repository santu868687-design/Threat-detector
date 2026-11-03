# AI PhishGuard handoff

Checkpoint: 04 November 2026 00:37 IST. Working local release 1.1.0; model quality and native extension
verification remain open. Deadline: Thursday 5 November 2026. Workspace: D:\threat detecter.

## Current build

Flask + SQLite + scikit-learn + vanilla HTML/CSS/JS + bundled Chart.js. Local-only,
multiple users with private history/analytics, URL and English spam/smishing scans,
CSV/TXT/pasted bulk URLs, CSV export, explainable warning signs and model voting.
Chrome/Edge Manifest V3 popup now supports pasted-link scanning, current-tab scans,
recent URL history, pairing/revocation, site exceptions and live warnings.

Backend models, patterns, score policy and source-build fingerprints are reflected
in a versioned protection profile. The extension checks every minute, invalidates
stale results and handles mid-scan revisions/account changes. No remote executable
code is used for updates. Source/permission changes need an unpacked extension
reload; backend feature changes need a matching schema and server restart.

## Measured models

- URL 20261103T183952Z: ensemble_url_gradient_boosting_url_streaming_fine_0.5. Accuracy 91.18%,
  precision 91.01%, recall 87.77%, F1 89.36%.
  Train/validation/test: 609,155/153,701/133,689; domain-group holdout.
- Message 20261103T173731Z: accuracy 98.71%, precision 98.77%,
  recall 94.12%, F1 96.39%; 931 grouped held-out messages.
- The 95% targets are aspirational and currently unmet, particularly URL recall.
  Rejected 99%+ formatting-biased UCI-only results must not be quoted as final.
  Full data, validation selection and qualitative errors are documented in
  EVALUATION.md, EXPERIMENTS.md, MODEL_CARD.md and QUALITATIVE_AUDIT.md.
- example.com still produces an unexpected high score; ordinary Google/GitHub/
  Microsoft roots improved through learned identity cues. No hard Safe override.

The full URL model uses a bounded-memory hashing/SGD learner plus categorical
boosting, selected/averaged on validation F1. URL schema is url-lexical-v3.
The 8 GB machine successfully trained 609,155 rows without a giant TF-IDF matrix.

## Verification

44 Python and 29 JavaScript tests passed (18 worker, 6 web-session, 5 popup).
They cover user isolation, CSRF, per-user history/export/delete, bulk validation,
model/policy reload, risk boundaries, account-generation races and popup escaping.
The new risk display retains two decimals so 69.99 is not rounded up to 70.0.

Browser QA: sign-in, message scan, pasted batch, actual CSV upload, persisted history,
charts/model reports, detail/voting trace, cross-tab logout and second-user empty
history/scanner. Desktop and 390px overview reviewed; no horizontal page overflow
and compact sign-out is accessible. Pasted-link/history popup behaviors have mocked
Chrome API coverage, not native browser proof.

Native Edge launch with --load-extension was rejected by automatic approval review
as blocked by policy. Do not bypass it. Real Chrome/Edge installation, actual page
warning/CSP behavior, SPA events and worker restart remain unverified. See EXTENSION.md.

A clean offline handoff ZIP has passed isolated extraction/model/API/assets tests.
Rebuild after changes with scripts/package_project.py and scripts/verify_bundle.py.
It excludes accounts/tokens/database/raw data/venv/browser profiles. Active trusted
models are included. Current archive is artifacts/AI-PhishGuard.zip.

## Git and next work

The initial working build is commit 505a351 on main. The current v3/full-data/popup
checkpoint is being committed and merged to main; inspect git status and log.
Next experiment: offline public domain-popularity as a learned feature to address
ordinary-domain false positives. Majestic Million's official page states CC BY 3.0.
No popularity reference is part of the current v3 model. An assisted benchmark must
be labeled separately, preserve source/date/hash, evaluate ranked/unranked subsets,
and explain that popularity is not safety. Never send private scanned URLs to a
third-party service. Keep v3 available for rollback and do not misrepresent metrics.

## Runtime

Local Flask http://127.0.0.1:5000, owned exec session 18868, PID 16624 at this
checkpoint. instance/server-info.json records command/PID; verify before stopping.
No training process remains; full-corpus log is instance/full-url-streaming.log.
Keep-awake is scripts/keep_awake.py, PID in instance/awake.pid, 12-hour cap from
22:15 IST on 3 November (roughly 10:15 IST on 4 November). No power-plan changes.
Create instance/stop-awake to release it. Browser preview is in-app tab 1.
Disposable QA credentials are only in ignored instance/visual-*.json; never package.

## Overnight controls

ACTIVE heartbeat: phishguard-overnight-build-and-usage-guard, attached to this chat.
Check get_usage_limits about every 10 minutes, then every 3 minutes after 80%.
At 95% stop new work, finish writes/checkpoint/HANDOFF, pause the heartbeat, release
keep-awake, and request shutdown.exe /s /t 0 without /f. Windows implies force-close
with a nonzero timeout. Do not discard unsaved applications. Report any policy
block instead of claiming shutdown. Last observed use: 38% primary, 14% weekly,
at approximately 00:27 IST on 4 November; no 95% threshold observed.
If all useful approved work is finished sooner, save handoff and stop continuation
rather than manufacture work or shut down before the requested threshold.

## Commands

```powershell
Set-Location -LiteralPath 'D:\threat detecter'
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
.\.venv\Scripts\python.exe scripts/write_evaluation.py
.\.venv\Scripts\python.exe scripts/audit_examples.py
.\.venv\Scripts\python.exe scripts/package_project.py
.\.venv\Scripts\python.exe scripts/verify_bundle.py
.\.venv\Scripts\python.exe run.py
```
