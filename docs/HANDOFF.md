# AI PhishGuard work handoff

Checkpoint: 3 November 2026, approximately 23:34 IST. Working local build; remaining
model-quality work and native browser-extension verification are not complete.
Workspace: D:\threat detecter. Deadline: Thursday 5 November 2026.

## Scope and current implementation

Local-only Flask/scikit-learn/SQLite/HTML/CSS/JS/Chart.js college project. Multiple
users with private history/analytics, English messages, pasted/CSV/TXT bulk URLs,
Chrome and Edge Manifest V3 after-navigation warnings. Public datasets allowed;
no paid APIs or runtime reputation service. No cloud hosting or store submission.

Web and extension call the same versioned detection service. The extension polls
model/policy/build metadata every minute, invalidates stale results, refreshes if
models change mid-scan, and refuses incompatible APIs/extensions. Backend feature
code changes require restart and matching feature schema; unpacked extension code
changes require reloading. Pattern rules explain observations, not extra score points.

Implemented: auth/CSRF, user-owned scans, filters/deletion/CSV export, bulk parsing,
analytics/charts, URL/message pages, model reports, token pairing/revocation, worker,
popup, warnings and site exceptions. Shared UI sessions clear private state on
logout/account change and reject old responses. Tests and maintained docs exist.

## Actual measured models

- URL: version 20261103T172614Z, equal-weight lexical logistic/structural gradient
  ensemble; accuracy 87.89%, precision 86.79%, recall 84.67%, F1 85.71%, 52,312
  grouped held-out examples. Below aspirational targets; false positives remain.
- Message: version 20261103T173731Z, SVM/NB ensemble (0.75/0.25); accuracy 98.71%,
  precision 98.77%, recall 94.12%, F1 96.39%, 931 grouped test examples. Positive
  means SMS spam or smishing. Recall is still below the proposed 95% target.
- Reports and current pointers are in models; docs/EVALUATION.md is generated
  from those pointers. No independent external or future-domain validation claimed.

Earlier UCI-only URL 99%+ results were misleading: all legitimate examples had
HTTPS+www formatting. HF-only also failed some bare roots. Do not quote those as
final evidence. Current URL representation removes scheme/www shortcuts, includes
raw URL text/structure, and does not fetch webpages. Known ordinary-domain false
positives (including Google in some revisions) are an important next quality task.
Never fix this by silently allowlisting or claiming unmeasured high accuracy.

## Data and reproducibility

Pinned UCI PhiUSIIL, HF urls.json at commit 55caf9af01ae498d68ff44886ff69a4b165eb54b,
UCI SMS Spam, and CC BY 4.0 Mendeley SMS phishing v1. Only raw URL/text and labels
are used; no downloaded Python is executed. Sources, licenses and checksums are
in data/sources.json and docs/DATASETS.md. New setup needs all three download
commands from README before retraining. Data overlap is deduplicated and grouped.

## Verification

- 41 Python tests passed at the latest run.
- 20 JavaScript tests passed in total: 15 worker + 5 web-session cases.
- Worker tests simulate browser APIs; they are not real extension integration.
- In-app browser: login, message scan, pasted batch, CSV upload, persisted history,
  counts/charts, model-report page, detail dialog and ensemble trace verified.
- Cross-tab logout and second-account empty history/scanner verified.
- 390px overview no horizontal overflow; sign-out visible. Desktop reviewed.
- A clean handoff ZIP passed an isolated offline extraction smoke test; it needs
  rebuilding after the most recent source/docs changes before final delivery.

Native Edge launch with the unpacked extension was rejected by automatic approval
review as blocked by policy. No bypass was attempted. Real Chrome/Edge installation,
page warnings, protected-page handling and service-worker restart remain unverified.
Follow docs/EXTENSION.md; do not invent a successful native-browser check.

## Next useful work

1. Save/commit this checkpoint and rebuild/verify the clean handoff bundle.
2. Improve URL generalization and ordinary-domain false positives with defensible
   URL-only features/data. Compare candidates on validation; report lower real
   results instead of cherry-picking or adding hidden hardcoded-safe overrides.
3. Possible next experiment: explicit TLD/file-extension categories, hostname
   entropy/structure and transparent brand-impersonation features. A handcrafted
   identity feature must not become a blanket trust decision; disclose its scope.
4. Keep model/input schemas compatible; publish artifacts/reports atomically.
   Restart the local server after Python/feature changes.
5. Native extension checks require an authorized supported installation path.
   Remaining manual tests include strict-CSP pages, extension reload, SPA changes,
   token revocation, backend outages and account changes with scans in flight.
6. Refresh docs, evaluation and package after accepted changes. No active training
   process remains at this checkpoint. Avoid repeating completed checks without
   new code or unresolved concerns.

## Running processes and artifacts

- Local Flask: http://127.0.0.1:5000; owned exec session 53834, process 13752 at
  this checkpoint. instance/server-info.json records its command/PID. Verify that
  identity before stopping a process; never kill unrelated Python processes.
- Keep-awake: scripts/keep_awake.py; PID in instance/awake.pid (3956 initially),
  no power-plan change, 12-hour safety cap. Create instance/stop-awake to release.
- Browser preview: agent-created in-app tab 1, currently visual-second QA user.
  Extra dataset/session tabs were closed. Mark handoff before ending a turn.
- Disposable local QA accounts: visual-review and visual-second. Generated
  credentials are only in ignored instance/*.json, never in source or packages.
- artifacts/AI-PhishGuard.zip is the clean bundle path. scripts/package_project.py
  excludes accounts/tokens/database/raw data/venv/browser profiles; verify using
  scripts/verify_bundle.py. Current screenshots are also under artifacts.

## Overnight usage and shutdown instructions

User requested ongoing useful work, 10-minute usage checks, 3-minute checks after
80%, and save/handoff plus PC shutdown at 95%. Attached ACTIVE heartbeat ID:
phishguard-overnight-build-and-usage-guard. Use get_usage_limits for account windows;
within long turns check approximately every 10 minutes as well. At 80% update its
interval to 3 minutes. At 95% stop starting work, finish writes/checkpoint/handoff,
pause the heartbeat, release keep-awake, and request Windows shutdown without /f.
Use shutdown.exe /s /t 0: a nonzero /t implicitly force-closes apps on Windows.
Do not discard unsaved user work; applications may block a non-forced shutdown.
If policy blocks shutdown, record the action and reason instead of claiming success.

Last check 23:34 IST: primary window reset and now shows 12% used; weekly 10%.
No 95% threshold has been observed. If all approved work finishes earlier, save
handoff and pause continuation rather than manufacture work or shut down early.

## Commands

```powershell
Set-Location -LiteralPath 'D:\threat detecter'
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
.\.venv\Scripts\python.exe scripts/write_evaluation.py
.\.venv\Scripts\python.exe scripts/package_project.py
.\.venv\Scripts\python.exe scripts/verify_bundle.py
.\.venv\Scripts\python.exe run.py
```

Read current pointers, live process metadata and git status before resuming.
