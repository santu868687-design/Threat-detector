# Verification record

## Automated commands

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
node --check app/static/app.js
node --check extension/background.js
node --check extension/popup.js
node --check extension/warning.js
```

Initial run on 3 November 2026: 30 Python tests and 8 worker tests passed. Later
changes require a fresh run; consult HANDOFF.md for the most recent result.

Python coverage includes authentication/CSRF, case-insensitive login, user-scoped
history/analytics/export/deletion, extension binding/revocation, duplicate request
handling, bulk partial failures and formats, paging/filters, CSV formula escaping,
origin/host rejection, URL parsing, model availability, checksum and policy reload.

The worker tests use simulated browser APIs. They cover paired identity, profile
revision cache invalidation, unavailable backend, disconnect, pause, permitted
backend URLs, exact-host exceptions and rejection of content-script API requests.
Model evaluation is a separate workflow and is not replaced by API fixture tests.

## Visual checks performed

The app serves HTTP 200 and was inspected in the in-app browser. Sign-in and a
message scan completed end to end, and a persisted result appeared in recent
history and the trend chart. Desktop layout was inspected at 1440×1000, and the
default narrow layout was inspected. The scan page displayed model signals and
warning explanations without browser console errors at that checkpoint.

Native Chrome/Edge extension installation, real service-worker lifecycle, and
page injection remain unverified: automatic approval review blocked launching an
isolated Edge instance with the unpacked extension. No browser-security bypass
was attempted. Follow EXTENSION.md for the remaining manual checks.

## Useful regression checks

- Update patterns while running; profile revision and observed flags must change.
- Publish a compatible model pointer; new scans change version, old history stays.
- Stop/revoke pairing; never reuse an old Safe result as current protection.
- Switch accounts with a pending scan; never show the previous user's result.
- Test CSV/TXT size/row limits and hostile display text without executing it.
- Confirm keyboard access and sign-out remain available at mobile widths.

## Latest implementation checkpoint

3 November 2026: 41 Python tests passed. JavaScript has 20 passing tests across
15 extension-worker and 5 web-session cases. The latter cover private UI reset,
late previous-user responses, server-owner mismatch, cross-tab session change,
and fresh CSRF acquisition after another tab replaces the anonymous cookie.

Browser checks additionally confirmed cross-tab logout, a second account's empty
history/scanner, CSV selection and upload (3 saved, 1 row error), details dialogs
and expanded ensemble voting trace. At a 390px viewport the overview has no page
horizontal overflow, and sign-out remains accessible. Screenshots are in ignored
artifacts/dashboard-preview.jpg and artifacts/mobile-preview.jpg.

An isolated extracted handoff ZIP passed offline model/API/history/analytics/assets
checks with socket connections disabled. Rebuild and reverify after later changes.

Latest checkpoint: 44 Python and 27 JavaScript tests passed (18 worker, 5 web-session,
4 popup). Pasted-link and popup history requests, HTML escaping, account clearing
and stale-response rejection have simulated-API coverage. This does not replace
native Chrome/Edge integration testing, which remains blocked as described above.
