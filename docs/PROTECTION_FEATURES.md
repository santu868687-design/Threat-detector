# Message verification, reviewed blocks and warning reports

## Message-to-site verification

Scan a pasted message first, then scan or visit its link while paired to the
same account. PhishGuard compares the URL against the latest 30 message scans
for that account. It recognizes payment and credential requests and checks
destination domains for India Post, DHL, FedEx, SBI and HDFC Bank. The feature
checks the supplied URL and does not resolve shorteners or follow redirects.
A listed domain match describes the hostname only. An unverified destination
can include a legitimate partner.

Try these inputs in the message scanner:

- India Post: track your parcel at https://www.indiapost.gov.in
- India Post: pay a delivery fee at https://indiapost.gov.in.example.org/pay
- DHL: verify your account at https://example.org/partner

The second and third addresses are demonstration inputs. To inspect the link
context without opening a destination, use the extension's pasted-link scanner.
If a message links to an unverified destination and asks for payment or
credentials, the extension can display a caution when a password, card, or
one-time-code field appears on that page. The check reads field attributes in
the browser and sends no field values. Existing model scores stay comparable.

Organization sources: [India Post](https://www.indiapost.gov.in/),
[DHL](https://www.dhl.com/), [FedEx](https://www.fedex.com/),
[SBI migration notice](https://bank.sbi/), [HDFC Bank](https://www.hdfc.bank.in/).

## Reviewed fast block list

The operator manages active rules in [Administration](ADMIN.md). A bundled
config/reviewed_threats.json can also supply read-only rules. Each entry has an exact
HTTP(S) URL, a short review reason, and a future UTC expiry. The shipped list
is empty. To demo safely, use https://example.org/phishguard-demo as a temporary
synthetic entry, label it as a demonstration in the reason, and set its expiry
to a few minutes from the test. The entry format is:

```json
[
  {
    "url": "https://example.org/phishguard-demo",
    "reason": "Synthetic demonstration entry",
    "expires_at": "YYYY-MM-DDTHH:MM:SS+00:00"
  }
]
```

Pair the extension and open its popup to refresh the profile and install the
rules. Exact reviewed matches use the browser's native blocked page. Optional
model Dangerous blocking uses the PhishGuard interstitial and timed Continue
anyway. Pausing protection removes session rules. Site exceptions apply to model
scans. Session rules can work during a Render cold
start after synchronization. Expired entries are removed on the next extension
alarm or profile refresh. Browser suspension can delay alarm delivery.

[Chrome session rules](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest/) ·
[Firefox session rules](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/declarativeNetRequest/updateSessionRules)

## False-positive review

Report a wrong warning on the branded block page submits the saved scan for
operator review. Each scan can have one report. Deleting the original scan
also deletes its report. Reported labels require an operator decision.

For local review, use PowerShell:

```powershell
.venv/Scripts/python.exe -m flask --app run review-warnings
.venv/Scripts/python.exe -m flask --app run review-warnings --report-id 1 --decision confirmed_false_positive
```

For Render free tier, the Blueprint generates PHISHGUARD_REVIEW_KEY. Use that
secret as the Bearer token for GET /api/operator/warning-reports to list pending
reports. Send PATCH to the same path with JSON containing report_id and decision.
Decisions are confirmed_false_positive and dismissed. Use the service's HTTPS
origin and keep the operator key separate from browser pairing tokens. The
operator endpoint is disabled when no review key is configured.

Retrieve confirmed examples with the CLI option --state confirmed_false_positive
or the operator API query ?state=confirmed_false_positive. Use these examples
to build a separate review dataset. Group fresh
evaluation cases by domain or campaign before comparing a model change.
