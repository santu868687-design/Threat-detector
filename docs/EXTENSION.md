# Browser extension setup and test guide

AI PhishGuard opens a full-page interstitial when a supported top-level URL is
classified as Suspicious or Dangerous. The page uses the extension's origin and
shows the score, destination, and available warning signs. Close this tab leaves
the page. Continue anyway becomes available after a 10-second precaution screen
and permits one navigation to that exact URL in the current tab. For a trusted
false positive, you can also add its exact hostname to Site exceptions. Pasted-link scans return a result without opening the site.

Live scans start at navigation commit and also run on single-page-app URL changes.
The browser can begin loading the destination before the verdict. The classifier
evaluates URL text. If the server is unavailable, the tab has no current verdict.
Restricted browser pages and the configured detection server are excluded.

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
2. Open https://example.com with the bundled URL model. The recorded development
   audit flags this reserved example domain as Suspicious, so it can exercise the
   interstitial without visiting a live phishing page. Model changes can alter
   that verdict. Close the tab from the warning page.
3. Check the extension popup, warning, dashboard login, and history in portrait
   mode. Revoke the pairing token in the dashboard and confirm the extension
   reports an unavailable connection.
4. After a free Render service has gone idle, run a pasted-link scan and verify
   that it can complete after the service wakes.

Local tests cover tab replacement, stale navigation handling, pairing and retry
deduplication. Mozilla's web-ext lint passes for the Firefox package. The mobile
layout preview was checked at 360 pixels. Actual Android installation, a live
Render cold start, and native interstitial behavior still require device testing.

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
