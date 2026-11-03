# Local API v1

Base URL: `http://127.0.0.1:5000`. JSON responses use `no-store` caching. Web
mutations need the signed-in session cookie and `X-CSRF-Token`. Obtain the CSRF
token from `GET /api/session` before login/registration as well.

Extension requests use `Authorization: Bearer <pairing token>` and
`X-Extension-ID: <32-letter browser extension ID>`. They omit cookies. When an
Origin header is present it must match the paired extension origin. Web requests
from unrelated origins and requests using non-loopback Host headers are rejected.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/session` | Current web user and CSRF token |
| POST | `/api/auth/register` | Register and sign in; username/password JSON |
| POST | `/api/auth/login` | Sign in; username/password JSON |
| POST | `/api/auth/logout` | Clear web session |
| GET | `/api/protection-profile` | Current model/policy/API/release versions |
| POST | `/api/scan` | Analyze one input; saves successful scan |
| POST | `/api/bulk` | Analyze up to 100 URL rows; web only |
| GET | `/api/history` | Filtered, paginated private history |
| DELETE | `/api/history` | Delete the web user's history |
| DELETE | `/api/history/<id>` | Delete an owned scan; web only |
| GET | `/api/history/export` | Filtered CSV export; web only |
| GET | `/api/analytics` | Private counts and 14-day UTC trends |
| GET | `/api/model-report` | Reports associated with current model pointers |
| GET | `/api/extension-tokens` | List the web user's pairing metadata |
| POST | `/api/extension-tokens` | Create a token for `extension_id`; shown once |
| DELETE | `/api/extension-tokens` | Revoke a token by numeric `id` |

## Scan

```json
{"kind":"url","input":"https://example.com"}
```

`kind` is `url` or `message`. URL maximum: 4096 characters. Message maximum:
10,000 characters. Extensions may scan URLs only and may supply a `request_id`
(1–128 characters) to make retries for a navigation idempotent per user.

Successful creation returns HTTP 201 with `id`, `kind`, `input`, `source`,
`created_at`, `score`, `status`, `summary`, `flags`, `model_signals`,
`model_version`, `policy_version`, `revision`, `thresholds`, `score_meaning`,
`limitations`, `model_output`, and `score_policy_version`. A duplicate navigation
request returns its existing record. Normal web scans always create a new record.

Risk is an index, not calibrated probability. See MODEL_CARD.md for its mapping.
Results are plain data: clients must escape input/flag strings before rendering.

## Bulk and history

Bulk accepts JSON `{"urls":"example.com\nhttps://another.example"}` or multipart
form field `file`. Files must be UTF-8 `.csv` or `.txt`; maximum request size is
1 MiB including multipart overhead. CSV uses one column or a column named `url`.
Each nonblank data row has a `row` number and either a saved `result` or an `error`.
Partial row failures do not undo successful rows. Top-level malformed/oversized
requests are rejected. Blank lines are omitted from the data-row numbering.

History/export filters: `kind=url|message`, `status=Safe|Suspicious|Dangerous`.
History adds `page=1...`; pages contain up to 20 records. All queries enforce user
ownership. Analytics totals count saved scan records, not unique URLs. Trends
combine URL/message scans while status cards count URLs only.

## Errors

Errors return `{"error":"Human-readable message"}`. Common codes: 400 invalid
input, 401 unauthenticated/invalid token, 403 CSRF/origin/operation disallowed,
404 unknown/unowned record, 409 username exists, 413 request too large, 429 login
attempt limit, 503 detection unavailable. Errors are not classified as Safe.
