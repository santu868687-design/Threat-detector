# Administration and browser blocking

Open `/admin` from the dashboard sidebar. Sign in to a regular workspace
account and unlock administration with the server's `PHISHGUARD_REVIEW_KEY`.
Use the generated Render environment secret for hosted mode. For local use,
set a strong random value of at least 32 characters before starting Flask.
The operator session expires after 15 minutes. Keep the key private.

The administration page can:

- Set the global browser blocking mode.
- Add or remove expiring exact malicious URL rules.
- Review or dismiss reported false positives.
- Open **Manage** next to an account to rename it, reset its password,
  suspend sign-in, or reactivate it. Reset and suspension end existing web
  sessions and revoke extension pairings. Scan history stays with the account.
- Inspect account scan history and pairings, delete a scan or clear history,
  and revoke individual or all pairings for an account.

## Blocking and known malware

Version 1.4.0 of the extension defaults to blocking **confirmed exact URLs**.
Suspicious and Dangerous model verdicts still appear in the badge and popup.
The optional Dangerous mode also blocks model Dangerous verdicts and can
interrupt legitimate sites. This change controls blocking behavior. It does
not retrain the classifier or reduce its measured error rates.

For known malware, paste verified URLs one per line into the confirmed list.
Set a reason and an expiry of 1 to 168 hours. The list supports up to 100
active entries. Prefer current verified records. URLhaus offers authenticated
malware URL exports. Review the entries and paste the needed URLs. The
application does not query the provider or visit those destinations.
[URLhaus Community API](https://urlhaus.abuse.ch/api/)

A rule matches one URL, including its path and query string. A rule for one
download on a shared host leaves its other URLs eligible for model analysis.
Rules take priority over hostname exceptions when the browser has synced
them. Supported browser request types are blocked before the request reaches
the destination. A newly added rule becomes available to the extension after
profile sync. Open the popup to refresh immediately.

Coverage depends on the active rules and browser request types. The
classifier sees URL text. Unknown malicious file contents, including files
from trusted hosts, require separate file inspection. Previously saved
records retain the original verdict and version.

Update installed extensions to 1.4.0 to get the new policy. Older add-ons
retain their previous blocking logic. Firefox production installations need
a newly signed package.

## URL reputation snapshots

Upload an authorized UTF-8 text file with one full URL per line in **URL
reputation snapshots**, along with the time the snapshot was obtained.
Choose the actual threat source, or use **reviewed-legitimate** for exact
addresses you independently verified. Use ISO 8601 UTC for the observation
time. Threat snapshots expire after 24 hours and reviewed legitimate
snapshots after seven days. A new import replaces the selected source.
Remove a snapshot in Administration to withdraw its verdicts immediately
from the API.

Use the Flask CLI for files exceeding the web request size limit.

```powershell
.\.venv\Scripts\python.exe -m flask --app run import-url-reputation urlhaus path/to/active-urls.txt --observed-at 2026-11-15T06:00:00Z
```

The example timestamp must be replaced with the actual observation time.
URLhaus authenticated downloads offer a text export. OpenPhish Community
Feed data is for permitted research and personal use under its terms.
[URLhaus API](https://urlhaus.abuse.ch/api/)
· [OpenPhish terms](https://www.openphish.com/terms.html)

The browser receives snapshot revisions and verdicts for its own submitted
URLs. Bulk snapshot matches use the API scan path. The separate operator
exact-rule list can also install network-layer blocks ahead of navigation.
