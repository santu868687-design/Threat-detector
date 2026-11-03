# AI PhishGuard architecture

Status: implemented component map, 4 November 2026. See docs/HANDOFF.md for
verification status and remaining work. Runtime is local Windows only.

## Components and flow

```mermaid
flowchart LR
    W[Web dashboard] --> A[Flask API on loopback]
    E[Chrome / Edge extension] --> A
    A --> U[Authentication and user scope]
    U --> S[Scan service]
    S --> V[Validation and feature extraction]
    V --> M[URL or message model]
    M --> R[Score, status and explanations]
    R --> D[(SQLite: user-owned results)]
    D --> H[History and analytics]
    H --> A
```

The API is the sole source of scan decisions for both clients. Models are cached
per process and reload when compatible versioned pointers change. Inference needs
no internet or raw datasets once model artifacts, Python dependencies and static
assets are installed. Models configured with public popularity context embed it
in the artifact; diagnostic-only grouping is separate from prediction inputs.

## Source layout

```text
app/
  __init__.py           Flask factory, auth, routes, API limits/origin checks
  features.py          Shared URL representation and structural feature transformer
  popularity.py        Hash-verified public reference loader used during training
  model_types.py       Persistable ensemble and bounded-memory URL learner
  detection.py         Model loading, risk mapping, warning explanations
  db.py                Schema v1, connections and persistence helpers
  templates/           Web pages
  static/              CSS, JavaScript, bundled Chart.js
extension/
  manifest.json        Manifest V3 permissions and entry points
  background.js        Navigation handling and API requests
  popup.html/css/js    Manual/current-tab scan and pairing UI
  warning.js           Isolated warning when page injection is permitted
config/                Versioned patterns and release compatibility metadata
ml/                    Dataset preparation, training, evaluation
data/                  Dataset manifests and ignored raw/processed inputs
models/                Trusted generated model artifacts and metadata
instance/              Ignored SQLite database and local secrets
tests/                 API, isolation, detection-contract and bulk tests
scripts/               Packaging, offline verification, audits and evaluation docs
docs/                  Setup, API, data, model, privacy, test and demo guides
run.py                 Local entry point
requirements.txt       Runtime dependency pins
requirements-dev.txt   Training/test dependency pins
README.md              Project entry point and quick start
architecture.md        This document
```

## Identity and private data

Web requests use authenticated sessions with CSRF protection for mutations.
Passwords are hashed. The extension uses an explicitly paired, revocable token
bound to one user. Only a hash of the token is stored server-side. Extension calls
use bearer authorization without web session cookies or query-string credentials.

Tables: users, extension_tokens, scans, and schema_migrations. Each scan
belongs to a user; every history, summary, detail, and deletion operation checks
ownership. Account switching must not expose previous users' extension history.
Database privacy is enforced by the application; the local database file is not
encrypted by default. Local secrets, tokens, scan records, and raw datasets do not
belong in version control.

## Analysis contract

Successful results contain scan ID, input type/source, normalized display input,
timestamp, risk score, security status, warning signs, explanation provenance,
model version, and score-policy version. Errors have their own state without
a fabricated Safe score. The risk index monotonically maps the validation-selected
model cutoff to 70 and a lower review band to 30; it is not calibrated probability.
Observed warning signs do not add score points. See docs/MODEL_CARD.md.

Training uses separate URL and message pipelines. Domain/template groups keep
related URLs and normalized near-duplicate messages in the same partition.
Preprocessing fits on training data; model/threshold selection uses validation.
The selected pipeline is evaluated on the grouped test partition. The public
popularity snapshot is unlabeled auxiliary context with temporal/source-bias
limitations; see docs/POPULARITY.md. SMS spam coverage does not establish universal
scam recognition.

## Extension behavior

Observe top-level HTTP/HTTPS navigation, debounce duplicate events, and submit
the URL to the local API under the paired user. Show returned status in the popup
and a visible warning for dangerous results. Warn after navigation; this design
does not promise to prevent the initial page load. Cache reuse must be bounded
and keyed to model/policy versions; cached display is not a new history record.
The extension polls the protection profile every minute, invalidates stale results,
and refuses incompatible API/minimum-extension versions. See docs/SYNCHRONIZATION.md.

Provide protection enable/disable, user-managed site exceptions, and clear
unpaired/backend-unavailable states. Internal browser pages and restricted pages
are unsupported for warning injection; use popup/badge status where possible.
Recheck tab identity and current URL before displaying delayed scan results.

## Local operation and limits

Bind the server to loopback and allow only configured extension origins for
extension requests. Keep the default demo independent of external scan APIs.
CSV/TXT validation enforces type, UTF-8 encoding, 100 URLs and 1 MiB per batch.
Individual row errors accompany persisted valid rows. Scanned inputs are escaped
before display.

Dashboard and charts are user-scoped. Count completed scan records, label URL and
message totals separately, and exclude validation errors from security classes.
Automatic navigation repeats should not inflate counts for the same navigation.
