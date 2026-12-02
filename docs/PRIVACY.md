# Privacy and local security

The app runs on loopback. Inference uses local models and does not send scanned
URLs/messages to external reputation or AI services. Initial dependency/dataset
downloads contact their public providers. Visiting a website still contacts that
website independently of this application.

## Stored data

- SQLite stores usernames, password hashes, successful scan inputs/results,
  timestamps, scan source, model/policy versions and explanations.
- Extension tokens are stored as SHA-256 hashes in SQLite; the plaintext is shown
  once on creation and stored in the paired browser's extension-local storage.
- Extension tab results/profile state are kept in browser session storage and
  cleared on disconnect, account pairing changes, or protection revision changes.
- Automatic extension scans record visited supported URLs under the paired user.
  URL query strings can contain sensitive information. Pause protection or use
  exact-hostname exceptions for sites you do not wish to record.
- The extension may send two yes-or-no observations about credential fields and
  form destinations on the visible top-level page. Experimental page scoring
  also accepts bounded counts of page elements. The app can store the
  observations and model decision with the scan. The extension keeps field
  values, page text, and form destination addresses in the browser.

No automatic expiry is implemented. Delete history/individual scans in the web
dashboard and revoke tokens to stop a connection. Web logout alone does not revoke
extension access. Disconnecting the popup removes its local token but does not
delete the server-side token; revoke it in the dashboard as well.

## Boundaries

Histories/analytics are isolated by application user ownership. The local database
is not encrypted; someone with access to your Windows files can read it directly.
The protected administration page gives an authenticated operator access to scan
records and pairing metadata for account support and moderation.
Do not use real secrets, OTPs, banking credentials, or private messages for a
classroom demo. CSV exports are local copies and are not removed by history deletion.
SQLite row deletion is not guaranteed secure physical erasure.

Passwords use Werkzeug's password hashing. Web mutations use CSRF tokens. The
server rejects unrelated web origins and non-loopback hostnames. Pairing binds a
token to a user and extension ID. Extension-local storage is restricted to trusted
extension contexts. These are demo safeguards, not a production security audit.

Keep `.venv`, `instance`, raw datasets, model binaries, browser test profiles and
personal scan exports out of Git. Do not include local secrets in assignment ZIPs.

The web client clears account-specific results, inputs, uploads and pairing tokens
on account/session changes. Cross-tab messages clear stale dashboards, response
owner headers detect session changes, and a session-generation guard discards late
responses from previous accounts. These checks complement server-side ownership;
they are not encryption or isolation from a person with access to local files.

Extension 1.7.0 additionally sends recognized brand IDs and four booleans about
login language and password forms. It does not send credential values, arbitrary
page text, HTML or form destination URLs. These observations are stored with the
scan. A background worker downloads the fixed public OpenPhish feed during
active use unless `PHISHGUARD_AUTO_REPUTATION=0`; no target website is fetched.
See [PAGE_IDENTITY.md](PAGE_IDENTITY.md) for scope and retention boundaries.
