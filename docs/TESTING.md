# Verification record

## Commands and latest results

4 November 2026: 49 Python tests and 29 JavaScript tests passed (18 extension-worker,
6 web-session, 5 popup). Ruff syntax/name/import checks passed. Model metrics are
in EVALUATION.md and are independent of these software tests.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
.\.venv\Scripts\ruff.exe check app ml scripts tests
node --check app/static/app.js
node --check extension/background.js
node --check extension/popup.js
node --check extension/warning.js
```

Python checks cover authentication/CSRF, per-user storage/export/deletion, extension
binding/revocation, retry deduplication, bulk formats/limits/partial failures,
URL validation, model checksum/schema/policy changes, score boundaries, streaming
serialization, frozen TF-IDF vocabulary and the explicit legacy feature adapter.
JavaScript checks cover identity, revision invalidation, outages, account/navigation
races, URL-only history, pasted links without target visits, escaping, session
reset and two-decimal score boundaries. Simulated browser APIs are not native
browser integration.

## Browser checks

Actual in-app-browser checks: login, URL/message scans, persisted history, dashboard
charts/model reports, CSV upload (3 saved, 1 invalid row), result details/ensemble
trace, cross-tab logout and second-user empty history. Desktop 1440px and mobile
390px layouts were inspected. At 390px the page has no horizontal overflow and
sign-out remains accessible. Temporary viewport overrides were reset.

Previews are in artifacts/dashboard-preview.jpg, mobile-preview.jpg and
model-performance-preview.jpg. Refresh previews after changing the active model.

The running backend also picked up a compatible model pointer without restarting:
its revision changed and the next real API scan matched the new version. This
verifies backend hot loading, not actual extension alarm/warning behavior.

## Offline handoff verification

Run scripts/package_project.py then scripts/verify_bundle.py after final changes.
The verifier checks the archive manifest, extracts into an isolated directory,
disables socket connections, and exercises login, real URL/message models,
history/analytics, protection/model reports and static assets. See
artifacts/bundle-verification.json for the latest archive hash and result.
Consult the verification JSON for the exact tested bundle; rebuild and reverify after later changes.

## Unverified native browser behavior

Automatic approval review rejected the isolated Edge launch with the unpacked
extension as blocked by policy. No bypass was attempted. Real Chrome/Edge
installation, service-worker suspend/restart, SPA navigation, permissions,
restricted pages and warning injection remain unverified. Complete EXTENSION.md's
manual checklist in both browsers before claiming validated native support.

## Regression checks for future changes

- Change patterns while running: profile revision and observed flags change.
- Publish a compatible model: new scans change version; saved history is retained.
- Revoke pairing or stop the backend: no stale Safe result represents protection.
- Switch accounts during a pending scan: no previous user's result is rendered.
- Check invalid/oversized/hostile file input and partial-success row handling.
- Keep sign-out and critical controls accessible at mobile widths.
# Warning and blocking verification on 2 December 2026

Backend 1.7.0 and extension 1.6.0 passed 65 Python tests and 48 JavaScript
tests. New worker regressions check the strictly-above-70 popup boundary, modal injection, the ten-second
override delay, dismissal on the current page, rejection of stale warning
actions, Go back, and Dangerous interstitial history navigation.

A native headless Edge check rendered the actual modal function at 390 px
and 1440 px, checking its modal state, countdown and both buttons. The UI
fixture used a shortened one-second deadline. Worker tests separately enforce
the production ten-second deadline. The isolated Edge extension-loading
attempt produced no worker. Full native extension lifecycle remains unverified.

The actual local Flask API and real extension worker were also exercised with
simulated browser APIs, a temporary database and Dangerous blocking enabled.
Three distinct OpenPhish-listed hostnames returned Dangerous at 83.41/100.
All three opened the branded interstitial and passed the timed continuation
check, with one history row per URL. Destinations were used only as URL text.

| Defanged hostname | Verdict | Worker block |
|---|---|---|
| obocjway30p-y9da7k4-8912655842-kouuiniiq[.]pages[.]dev | Dangerous, 83.41 | Passed |
| j0m6b-z7f-q1ki-frhxl-20-11-2026-aa[.]pages[.]dev | Dangerous, 83.41 | Passed |
| oygzq-tsn-u8dm-jk1or-20-11-2026-aa[.]pages[.]dev | Dangerous, 83.41 | Passed |

These are selected examples on a shared hosting provider. The selection
evaluated 19 feed URLs, obtaining three Dangerous, nine Suspicious and seven
Safe verdicts. The seven Safe results are misses against the feed labels.
This check establishes the three selected worker blocks and does not meet
the project's accuracy gate. Full local evidence is saved in the ignored
instance/three-threat-verification.json file.

Source [OpenPhish Community Feed](https://www.openphish.com/phishing_feeds.html).
