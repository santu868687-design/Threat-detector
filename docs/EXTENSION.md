# Browser extension setup and test guide

Extension 1.4.0 shows model verdicts in the badge and popup. The default policy
blocks confirmed exact URLs. An administrator can enable full-page interstitials
for model Dangerous verdicts. The interstitial shows the score, reasons, and
destination, and enables Continue anyway after ten seconds. Synced confirmed
rules can instead stop the request at the browser network layer. Site
exceptions skip automatic model scans. They leave confirmed URL rules in place.
Pasted-link scans return a result without opening the site.

Live scans start at navigation commit and also run on single-page-app URL changes.
Extension 1.5.0 can read form attributes on the visible top-level page when a
paired server requests the browser evidence protocol. It sends two boolean
observations. A visible credential form with an external destination adds a
reason to review the result. Restricted, background, and pasted-link scans
use URL analysis. A current-tab scan can check forms that loaded later.
Site comparison uses hostname grouping and can be ambiguous for shared hosting
and legitimate external authentication providers.
If the tab still reports the previous URL, the extension retries when the new
document finishes loading. The retry reuses the history request ID. The browser
can begin loading the destination before the verdict. A direct download may
start without committing a document. Paste unfamiliar links into the scanner
before opening them. Restricted browser pages and the configured detection
server are excluded.

If the popup shows Unavailable, check its error message and the server address.
Allow the extension to access the detection server in the browser's site
permissions. If a token was revoked or the pairing ID changed after installing,
generate a fresh token for the current ID. Render Free may take about a minute
to wake. A connection or scan error means that the current page has no verdict.

The versioned server profile keeps the clients aligned with the active model and
threat patterns. Local installations poll every minute. Hosted installations
refresh during use so the free service can sleep. A revision change or account
switch removes cached scan details. The interstitial stays in place until you
close it or navigate elsewhere.

See [protection feature setup](PROTECTION_FEATURES.md) for message-linked
form warnings, the reviewed URL list and operator report review.

## Chrome and Edge

1. Open chrome://extensions or edge://extensions, enable Developer mode, and
   load the project's extension folder unpacked.
2. Copy the pairing ID from the popup. Generate a token in the dashboard under
   Browser extension.
3. Pair with http://127.0.0.1:5000 or your Render HTTPS origin.
4. Reload an existing unpacked installation after updating its files.

## Firefox on Android

1. Build the submission ZIP with .venv/Scripts/python.exe -m scripts.package_firefox.
2. Submit artifacts/AI-PhishGuard-Firefox-unsigned.zip to Mozilla Add-ons for
   **unlisted signing** and download the signed XPI. The package targets Firefox
   142 and later and declares URL and authentication data transmission.
3. On Android, open Firefox Settings, then About Firefox. Tap the Firefox logo
   five times. Use Settings > Install Extension from File and select the signed
   XPI.
4. Open PhishGuard in Firefox's extensions menu. Copy its popup pairing ID.
   Pair it with your Render HTTPS origin and a token created for that ID.
   The Firefox pairing ID is specific to the installation.

[Mozilla's installation guide](https://extensionworkshop.com/documentation/publish/install-self-distributed/)

## Device test

1. Pair against an active backend and open https://example.org. Check the popup
   and dashboard history to confirm the scan was saved.
2. Open https://example.org/secure/login/verify-account. This reserved-domain
   demo address previously scored 94.18, Dangerous. Under the default policy,
   confirm the badge and popup without an interstitial. To demonstrate the
   countdown in an isolated demo instance, temporarily choose the Dangerous
   mode in Administration, refresh the popup, and revisit the demo URL.
3. Check the extension popup, warning, dashboard login, and history in portrait
   mode. Revoke the pairing token in the dashboard and confirm the extension
   reports an unavailable connection.
4. After a free Render service has gone idle, run a pasted-link scan and verify
   that it can complete after the service wakes.

Local tests cover tab replacement, navigation completion retry, pairing,
host permission errors and request deduplication. The mobile layout preview was
checked at 360 pixels. Actual Android installation, a live Render cold start,
and native interstitial behavior still require device testing.

## Enable public installation

The dashboard's Browser extension page shows an installation card above pairing.
Set the applicable variables in the Render service's Environment settings after
publishing the project's own listings:

| Variable | Value |
|---|---|
| PHISHGUARD_CHROME_STORE_URL | Published Chrome Web Store product page |
| PHISHGUARD_EDGE_STORE_URL | Published Microsoft Edge Add-ons product page |
| PHISHGUARD_FIREFOX_STORE_URL | Published Mozilla Add-ons product page with the intended platforms enabled |

Use the link for the exact listing, including its ID or slug. An unconfigured
browser shows a publication status. Ordinary public Chrome and Edge users use
their respective stores. A Mozilla Add-ons listing is the direct installation
path for Firefox on Android.

For an unlisted Firefox release, submit the Firefox ZIP to Mozilla for signing.
Save Mozilla's returned XPI as releases/ai-phishguard.xpi, commit it and redeploy.
The signed add-on ID and version must match the project's current Firefox build.
Desktop Firefox can open the install prompt from the dashboard. Firefox Android
downloads the signed XPI and can install it through Settings. Use Mozilla Add-ons
for direct installation on Android.

- [Chrome distribution](https://developer.chrome.com/docs/extensions/how-to/distribute)
- [Microsoft Edge publishing](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/publish-extension)
- [Mozilla self-distribution](https://extensionworkshop.com/documentation/publish/self-distribution/)
# Suspicious site dialog in extension 1.6.0

A current-page model verdict with a score strictly above 70/100 opens an on-page modal with the
address, score, reasons, precautions, Go back and Continue anyway. Continue
unlocks after ten seconds, enforced again by the worker. Dismissal applies
to that cached document and protection revision. Reloading the page can
warn again. A pasted URL scan reports its result in the extension popup.
The dialog requires browser permission to inject into the destination.

Go back uses browser history and falls back to a blank page when history
is unavailable. The Dangerous interstitial also offers Go back. Its back
action avoids leaving the user on the flagged history entry.

Default blocking still applies to confirmed exact threats. Select Dangerous
mode in Administration to also interrupt Dangerous model verdicts. A Render
backend update synchronizes detection policy. Install extension 1.6.0 to
receive these browser UI changes. Firefox production packages need Mozilla
signing before installation.

Extension 1.7.0 adds negotiated credential-page identity inspection. A convincing
custom domain can trigger an impersonation warning when it claims a supported
brand and requests its password. The backend also refreshes current OpenPhish
evidence during active use. Install/reload the new extension code; updating the
backend alone does not install browser code. See [PAGE_IDENTITY.md](PAGE_IDENTITY.md)
for the exact rule, supported brands, privacy and evaluation limits.
