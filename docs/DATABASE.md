# SQLite storage

Location: `instance/phishguard.sqlite3`. Connections enforce foreign keys and
use WAL mode. The first startup applies idempotent schema version 1 from
`app/db.py`. There is no general-purpose migration runner yet; schema changes
must add an explicit versioned migration before changing existing data.

| Table | Important fields | Role |
|---|---|---|
| users | id, username, password_hash, created_at | Case-insensitive unique local accounts |
| extension_tokens | id, user_id, token_hash, extension_id, created_at | Revocable per-user credentials |
| scans | id, user_id, kind, input, source, score, status, result, request_id, created_at | User-owned results |
| schema_migrations | version | Applied schema markers |

`result` contains the complete analysis JSON including model/policy versions and
explanations, preserving the meaning of historical scans after an update.
`request_id` is nullable and unique together with `user_id`, preventing duplicate
extension retries from creating multiple records. Different users can use the same
navigation identifier. The `(user_id,created_at)` index supports private history.

All history, analytics, exports and deletion queries filter by the authenticated
user ID. The user ID is taken from the session or token, never the scan payload.
No user list or cross-user scan lookup is exposed in the dashboard.

Back up the database only while the application is stopped, including secret.key
if sessions must be preserved. In WAL mode, copying only the main database during
writes can lose committed changes; stop the application or use SQLite backup.
Deleting history removes application rows but is not a secure disk-wipe promise.
There is no automatic retention expiry or account-deletion flow in version 1.
