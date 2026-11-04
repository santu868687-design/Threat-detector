# Web app and extension synchronization

## Single source of detection truth

The extension does not contain a second frozen classifier. It calls the same Flask
scan service as the web dashboard. Compatible model, threshold and pattern updates
therefore apply to every subsequent scan from either client.

Models configured to use offline popularity embed that dictionary in the URL artifact. A new
snapshot requires retraining/publishing a compatible model; its checksum/version
then changes the profile revision. Merely downloading a new CSV does not mutate a
running model or bypass validation. Models using the reference only for diagnostic
grouping do not use its ranks during prediction. The extension needs no separate reference file.

`GET /api/protection-profile` exposes API/app/policy versions, both model versions
and checksums, score policy, minimum extension version and a content-derived
revision. Patterns are read from `config/threat_patterns.json`; release metadata
is read from `config/release.json`. The revision includes the full pattern content,
so even a pattern edit without a version bump invalidates cached results.
The revision also includes a backend source-build fingerprint captured at server
startup, so a backend code update plus restart invalidates extension caches even
if the human-readable application version was not changed.

Normal scans cache the profile for up to one minute. The browser alarm polls
local backends and rescans up to 20 open tabs on a revision change. Hosted
backends refresh during use, which allows the free Render service to sleep.
A changed revision clears cached details. A block page already shown stays
in the tab until the user leaves it.

## Model publication

Train into a versioned `.joblib` artifact. Write its report, checksum and threshold
before replacing `<kind>-current.json` atomically. The service validates the
checksum before loading a changed artifact, caches the loaded model, and retains
old artifacts for rollback. Never overwrite an active artifact in place.

Feature-extractor changes require a matching `FEATURE_SCHEMA_VERSION`, retraining
and a server restart. Compatible model artifacts/pointers and pattern edits can
be picked up without a restart. Stored history is immutable evidence from the
original scan; it is not silently rewritten with new scores.

## Boundaries

- Models/rules/thresholds: automatic through backend scans and revision checks.
- Backend Python code: restart the server after updating.
- Extension JavaScript/HTML/CSS/permissions: reload the unpacked extension.
- API incompatibility/minimum extension mismatch: show an update error; do not
  label an unavailable analysis Safe or try to download executable code.
- Pairing switch/disconnect: clear session-cached history/results and warnings.

No remote JavaScript is fetched or executed as a synchronization mechanism.
