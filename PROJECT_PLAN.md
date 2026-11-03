# AI PhishGuard — scope and implementation plan

Status: working local implementation; model-quality and browser-extension verification work continues. Updated 3 November 2026.
Delivery: college demonstration, Thursday 5 November 2026 (Asia/Kolkata).

## Objective and agreed technology

Build a web application and browser extension that analyze URLs, explain risk,
show a score from 0–100 and a Safe/Suspicious/Dangerous classification, and retain
scan history. The web application also analyzes scam messages, supports bulk URL
scanning, and displays threat analytics.

Retain the requested stack: HTML/CSS/JavaScript, Python Flask, scikit-learn,
SQLite, Chart.js, and VS Code. Use one analysis service for the web application
and extension so equivalent inputs and model versions produce consistent results.

## Confirmed decisions

- College project, due Thursday 5 November 2026.
- Local-only Windows app and extension; no hosting.
- Chrome and Edge; after-navigation scanning and warnings.
- Public labeled datasets allowed; no paid APIs; local analysis by default.
- Multiple users, login, and private per-user histories and analytics.
- English messages; pasted URLs and CSV/TXT upload.
- Working demonstration, strong measured accuracy/precision/recall, architecture.md,
  and maintainable Markdown documentation.

Implementation defaults: unpacked extension installation; registration/login/logout;
revocable per-user extension pairing; no target-page fetching or external scanning
APIs; text-only message analysis; no store submission. Start with configurable
100-URL/1 MiB batch limits. Store successful scan inputs/results locally until
deleted by the owning user and disclose this behavior. Use AI PhishGuard branding.

Proposed aspirational evaluation target: at least 95% accuracy, positive-class
precision, and positive-class recall for each model separately. This is not a
promised result: document actual held-out measurements and any shortfall. Never
tune models or thresholds against the final test set.

Schedule: 3 November — environment, data, baseline models, API/authentication;
4 November — dashboard, bulk scanning, extension and integration;
5 November — final evaluation, browser checks, documentation and demo rehearsal.

## Implemented architecture

- Web UI: dashboard, URL scanner, message scanner, bulk scanner, history/settings.
- Flask API: validation, URL/message analysis, history, analytics, bulk processing.
- Detection service: separate trained URL and message models; explicit URL warning
  features; versioned model artifacts and score policy.
- SQLite: scan records, timestamps, input type, source (web/extension), model
  version, score, status, structured explanation, and mandatory user ownership.
  Scope all history, analytics, and deletion queries to the authenticated user.
- Extension: popup URL/current-tab scanner, feature explanation, history access,
  background navigation handling, warning UI, and configurable API endpoint.

For a local backend, extension protection depends on the local service running.
An unreachable service produces an unavailable state, never a Safe result.
Offline inference in the extension would be separate scope.

## Detection and score design

- Train a real URL classifier on labeled legitimate/phishing URLs. Candidate
  features include URL structure, character patterns, host structure, encoding,
  and impersonation-related signals. A single feature such as HTTP or a long URL
  must not be treated as proof of phishing.
- Train a separate text classifier for scam messages using an appropriate labeled
  corpus and a scikit-learn text pipeline. SMS spam labels are not automatically
  equivalent to all scam categories; document dataset coverage.
- Compare simple reproducible baselines before selecting models. Do not train a
  toy dataset and represent its results as real-world validation.
- Define whether 0–100 is a calibrated model probability or a composite risk
  index. If heuristic signals alter the score, disclose that policy. Do not label
  an arbitrary score as confidence or certainty.
- Select Safe/Suspicious/Dangerous thresholds from validation results and the
  client's tolerance for false alarms. Any initial thresholds are provisional.
- Separate observed warning signs from model-attribution explanations. Display
  which signals contributed where the chosen model supports attribution.
- Safe means low detected risk, not a guarantee. Invalid input, failed analysis,
  and unsupported browser pages have separate states and no fabricated score.
- Default to analyzing supplied text/URLs without fetching target pages. If page
  fetching, redirect resolution, or reputation services are requested, plan their
  access controls, timeouts, privacy, and failure handling explicitly.

## Delivery phases and completion criteria

1. **Confirm scope and environment.** Record answers above; verify dependency
   compatibility with the chosen Python interpreter; create a project virtual
   environment and dependency locks; establish repository and configuration.
2. **Data and detection.** Record dataset sources, licenses, label meanings, and
   collection dates. Deduplicate; separate URL domains across evaluation splits
   where practical; keep preprocessing inside pipelines; evaluate on held-out
   data. Deliver model artifacts and a reproducible evaluation report.
3. **Backend and storage.** Implement consistent analysis responses, input limits,
   bounded bulk jobs, migrations, history filters/deletion, and analytics. Decide
   authentication, extension pairing, and allowed origins from the chosen runtime.
4. **Web application.** Build responsive scanner pages and dashboard with URL
   totals, Safe/Suspicious/Dangerous URL counts, score explanations, recent scans,
   status distribution, and time trends. Keep message and URL totals distinguishable.
5. **Extension.** Implement popup and live warnings against the same API. Handle
   service-worker restarts, duplicate navigation events, supported URL schemes,
   allowlisted sites, API timeouts, and backend unavailability. Explain permissions.
6. **Verification and handoff.** Verify scanner/API behavior, history and analytics
   consistency, bulk limits, model loading, and extension end-to-end behavior.
   Deliver setup instructions, dataset/model notes, extension installation guide,
   demonstration examples, and agreed reports/exports.

## Acceptance evidence

- Every requested module works end-to-end with persisted results.
- Each successful scan exposes score, status, explanation, and model version.
- Dashboard counts match stored scans; define whether totals count scans or unique
  inputs, and handle automatic extension repeats consistently.
- Report precision, recall, F1, confusion matrix, and false-positive rate for each
  model on held-out data; include class balance and dataset limitations. The proposed
  aspirational targets above do not replace reporting actual measurements.
- Test invalid/oversized input, displayed hostile text, unavailable API, protected
  browser pages, and navigation repeats without misreporting them as safe scans.
- Demonstrate using inert examples; do not require opening live malicious pages.

## Environment and dependencies

The isolated .venv uses Python 3.14.7 with compatible Windows scientific wheels.
Flask, scikit-learn, NumPy, joblib, pytest and requests are installed; exact versions
are in requirements-lock.txt. Node 26.8.1, Git 2.45.1 and VS Code are available.
Chart.js 4.5.1 and its MIT license are bundled locally. No paid API is required.

## Additional synchronization requirement

The extension uses the same current backend models and threat policy as the web
app. A one-minute protection-profile check invalidates cached results on model,
policy, score-policy or backend-build changes. Backend code requires restart;
unpacked extension code/permission changes require reloading the extension.
See docs/SYNCHRONIZATION.md for the exact contract and verification limits.

## Skills and tooling

- Sites planning guidance has been reviewed. Its hosted runtime is Cloudflare
  Workers; preserve the client's Flask/SQLite stack and choose compatible hosting
  if deployment is requested. No Site registration or deployment has been started.
- Use computer-use guidance when performing browser/extension visual QA.
- Use document/PDF/presentation skills only for requested handoff artifacts;
  spreadsheet guidance only if spreadsheet work is actually required.
- No new skill or plugin installation is currently needed. Reassess only if an
  agreed requirement needs an unavailable service or capability.

## Technical references

- Chrome Manifest V3 request handling:
  https://developer.chrome.com/docs/extensions/reference/api/webRequest
- scikit-learn pipelines and data leakage:
  https://scikit-learn.org/stable/common_pitfalls
- Flask production deployment:
  https://flask.palletsprojects.com/en/stable/deploying/
