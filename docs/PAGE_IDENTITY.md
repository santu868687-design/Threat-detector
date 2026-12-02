# Page identity and current threat evidence

Release: backend 1.8.0, extension 1.7.0.

## Decision sequence

1. Expiring, exact URL evidence from OpenPhish, URLhaus and administrator reviews retains its existing priority. A malicious path on a familiar host can match; the rest of that host is not automatically blocked or trusted.
2. Existing URL models and the optional experimental page model produce their usual scores.
3. The paired extension inspects the visible top-level document. A single recognized brand in its title/headings, login language, a visible enabled password field and a domain outside that brand's configured domains together raise the risk index to at least 75. This is an impersonation warning, not confirmation of malicious intent. Cross-site password POST and unencrypted password forms add explanations, but do not alone raise the score.
4. Existing enforcement applies: confirmed exact threats block under the default administration policy. Unconfirmed results above 70 show the warning modal with Go back and the ten-second Continue anyway delay. Administration's Dangerous mode also blocks Dangerous heuristic/model results.

This catches a previously unlisted custom domain that imitates a supported login brand even when the address itself looks ordinary. It cannot detect every custom-domain scam. The registry currently covers Google, Microsoft, PayPal, Apple, Amazon, GitHub and OpenAI; it does not perform logo recognition, ownership verification, malware/file analysis or network interception.

## False-positive boundaries

Brand words alone, forms alone and multi-brand OAuth menus do not activate the rule. Official-domain matching requires an exact hostname or dot-separated subdomain boundary. Official domains are only an exception to this identity rule: they do not suppress model or exact-threat findings. Administrator-reviewed legitimate URL exceptions retain the existing policy priority.

Legitimate third-party identity services, regional brand domains absent from the registry, custom enterprise portals and unrelated brand headings beside a password form can still warn. The result explicitly says the domain is unverified. Review and extend `config/page_identity.json` when authorized legitimate login locations are missing; avoid broad shared-host exemptions.

## Fresh threat evidence

During authenticated active use, a background worker downloads the fixed OpenPhish community feed, with an eight-second timeout and five MiB limit. Successful snapshots refresh after twelve hours and expire after twenty-four hours. Refresh state survives normal restarts through the database snapshot timestamp. Failures retry after five minutes during further active use and preserve existing unexpired evidence. The first request can complete before an initial refresh; results without any active threat snapshot display a coverage note.

No target site is fetched by this worker. It downloads only the fixed provider URL and stores URL hashes in the existing reputation tables. A successful replacement changes the versioned protection profile, invalidating extension cached verdicts on its next profile check. An expired snapshot no longer confirms threats. The administrator sees refresh status in URL reputation snapshots.

OpenPhish community use here is for this academic project; review [the provider terms](https://www.openphish.com/terms.html) before operating another service. [The community feed](https://www.openphish.com/phishing_feeds.html) updates every twelve hours. Set `PHISHGUARD_AUTO_REPUTATION=0` to disable automatic downloads. URLhaus remains a manual authorized snapshot import; its current API requires a free Auth-Key, which this project has not been given. Feed coverage is incomplete and time-sensitive.

## Privacy and compatibility

Only recognized brand IDs and four booleans are submitted as `page_identity`. Password values, arbitrary page text, HTML, headings and form destination URLs are not submitted. These derived observations are saved with the existing scan result and available to authorized account/admin views under the existing data policy. The server validates the schema and accepts it only from paired extension tokens. Restricted pages, background tabs and failed injections fall back to URL-only analysis and report that page identity was not inspected.

The new profile advertises `page_identity_version: 1` and `page_identity_policy`; the policy participates in the revision hash. Old extensions continue URL-only/legacy page analysis. Install or reload extension 1.7.0 to collect identity evidence; a backend update cannot update installed extension code. Firefox release installation still requires Mozilla signing. Late dynamically inserted forms, closed shadow roots and subframe-only login forms are outside this inspection.

## Reproduction

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/*.test.cjs
node scripts/verify_page_identity_browser.cjs <path-to-playwright-module>
.\.venv\Scripts\python.exe -m pip install openpyxl==3.1.5
.\.venv\Scripts\python.exe -m ml.evaluate_page_identity instance/compphish-complete.zip instance/compphish-Mapping_File.xlsx instance/page-identity-archive.json
```

The browser script uses controlled, intercepted pages in headless Edge. It tests the real extraction function, not native installed-extension lifecycle. The archive script never executes captures or visits their URLs. Its static password-field approximation cannot reproduce CSS visibility or JavaScript, and its rule-only statistics must not be presented as combined-system accuracy. No score threshold was tuned on these audit pages.
