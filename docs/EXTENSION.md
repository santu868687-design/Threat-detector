# Chrome and Edge extension

The unpacked Manifest V3 extension lives in `extension/`. Install it using the
browser's extension-management page and pair it following README.md.

## Files

- `manifest.json`: permissions and service-worker/popup entry points.
- `background.js`: API access, navigation, deduplication, profile sync, caching,
  account pairing, exceptions and badge state.
- `popup.html`, `popup.css`, `popup.js`: account connection and manual inspection.
- `warning.js`: isolated-world warning rendered in a closed shadow root.

## Permissions

| Permission | Reason |
|---|---|
| storage | Pairing settings, exceptions, session-cached results |
| tabs | Read current-tab URLs, verify a page did not change during analysis |
| webNavigation | Trigger top-level after-navigation and SPA URL scans |
| scripting | Inject the warning after a suspicious/dangerous result |
| alarms | Check backend protection revisions every minute |
| HTTP/HTTPS host access | Analyze visited URLs through the local API and inject warnings |

The broad host access is required by live warnings across sites. This build is
local/unpacked, not submitted to an extension store. No remote executable code is
downloaded. API access remains in the worker, not the visited page's content script.

## Behavior

With live protection enabled, scan supported top-level HTTP/HTTPS URLs after
navigation and relevant SPA updates. Skip the application's local backend pages
and exact hostnames in the user's exception list. Cache equivalent recent results
for five minutes within the same account and protection revision. A manual scan
always requests analysis, even for an exception or when live protection is paused.

Dangerous and Suspicious results produce badges and page warnings where browser
injection is allowed. Internal/restricted pages may refuse injection; use the popup.
The extension cannot block the initial request. A stopped backend produces an
unavailable state and removes cached Safe results.

Every navigation result is checked against the tab's current URL before display.
Retries use per-user request identifiers to avoid duplicate history. A model/policy
revision change invalidates caches; see SYNCHRONIZATION.md.

## Local testing status

Automated worker tests cover API identity, revision changes, outage, disconnect,
pause, endpoint validation, exception validation and rejected content-page messages.
They simulate Chrome APIs and do not prove actual browser installation/injection.
Native Edge launch with an unpacked extension was blocked by automatic approval
review in this session. Manual Chrome/Edge installation and end-to-end integration
remain a required check unless a later handoff records successful completion.

## Manual verification checklist

1. Pair with user A; navigate a benign page and inspect popup/badge.
2. Manually scan a safe inert suspicious URL; verify its record in A's history.
3. Use a controlled test page to check warning injection for a flagged result.
4. Update a pattern and version; after one alarm verify revision/cache changes.
5. Stop Flask; confirm Unavailable instead of a cached Safe result.
6. Revoke the token; confirm subsequent API calls fail.
7. Pair user B; verify no cached A result is visible and new scans belong to B.
8. Pause, add an exception, then test both automatic and manual scan behavior.
9. Navigate away while a scan is pending; confirm the old warning is not shown.
10. Repeat in both Chrome and Edge; record actual browser versions.

## Version 1.1 popup additions

Paste a link into Check a link before opening it to analyze it through the local
API. This does not visit the target, inject a warning into an unrelated tab, or
change that tab's badge. Current-tab scanning remains a separate action.
Recent URL scans fetch the paired account's history directly from Flask. Selecting
one shows its saved result and model version; re-scan for current analysis.
Account changes clear this popup state and reject late previous-account responses.
Open dashboard uses the web session: sign into the paired account there to see
its extension scans. Web login and extension pairing are separate identities.
