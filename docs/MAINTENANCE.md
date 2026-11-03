# Maintenance guide

## Development workflow

Use the project virtual environment and keep secrets/runtime data ignored. Run
the focused test suite after changing authentication, storage, analysis contracts,
or worker behavior. Use local browser QA after changing UI interactions/layout.

Keep API routes/authentication in `app/__init__.py`, database operations in
`app/db.py`, detection/scoring in `app/detection.py`, shared feature extraction in
`app/features.py`, and training in `ml/`. As the project grows, split routes into
Flask blueprints rather than duplicating analysis in clients.

## Retraining

1. Record new data source, label meaning, license, download date, checksum.
2. Deduplicate and remove conflicting labels; preserve independent evaluation.
3. Group related domains/templates across splits and fit preprocessing on training.
4. Compare candidates and choose thresholds using validation, not final test data.
5. Inspect representative examples and collection biases; test scores alone can
   conceal shortcuts. Document failed experiments rather than presenting them.
6. Publish a versioned artifact/report and atomic current pointer. Validate its
   checksum and smoke tests before relying on it in a demo.
7. Regenerate the evaluation/model-card documents with the actual accepted results.

Keep prior artifacts for rollback. A rollback replaces the pointer atomically with
an earlier compatible artifact/version/checksum/threshold/report combination; it
changes the protection revision and invalidates extension caches automatically.

## Pattern and code changes

Edit `config/threat_patterns.json` with valid JSON and regular expressions. Bump
its human-readable version; use an atomic file replacement for updates while the
server runs. Pattern rules affect displayed observations, not arbitrary score
points. New patterns cannot be claimed to improve accuracy without evaluation.

Update `config/release.json` for an application release. For incompatible API
changes increment the API version/minimum extension version and update extension
code. Reload the unpacked extension after its code changes.

Changing shared URL feature extraction requires bumping FEATURE_SCHEMA_VERSION,
retraining and restarting Flask. Never load untrusted pickle/joblib files, even
when someone supplies a checksum; model provenance must be trusted.

## Database and dependencies

Back up SQLite safely before schema changes. Add explicit migrations for existing
instances; editing CREATE TABLE alone does not alter an existing table.
Update package pins intentionally, verify compatible wheels for the selected
Python, run relevant checks, then refresh `requirements-lock.txt`. Chart.js is
vendored at 4.5.1; preserve its MIT license when replacing it.
