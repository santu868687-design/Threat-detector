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
