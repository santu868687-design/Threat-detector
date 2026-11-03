# Requirement verification

College delivery target: Thursday, 5 November 2026. This checklist distinguishes
implemented behavior from verification still requiring a real browser extension.
Current measured metrics are generated in EVALUATION.md, not assumed from targets.

| Requirement | Implementation | Verification |
|---|---|---|
| URL scanner | Local sklearn inference, 0-100 index and three statuses | Python model/API checks and web UI scans |
| English message scanner | Word/character models for SMS spam/smishing | Real-model/API check and web UI scans |
| Explainable detection | Versioned observations, supported linear contributions, ensemble trace | Python checks and expanded web results |
| Login/private records | Password hashing, per-user SQLite ownership, private dashboard | API isolation and cross-tab/session browser checks |
| Bulk URLs | Paste, UTF-8 CSV/TXT, row-level errors, 100-row/1 MiB limits | API checks and browser file upload |
| Analytics/history | User counts, charts, paged/filtered history, deletion, CSV export | API tests, browser dashboard and isolated bundle smoke |
| Extension manual scan | Current tab or pasted URL without visiting it | Mocked worker/popup tests; native installation pending |
| After-navigation protection | Badge and injected warning, exceptions and pause | Mocked race/navigation tests; native lifecycle/injection pending |
| Automatic detection updates | Backend model/policy revision, cache invalidation, one-minute polling | Backend revision and simulated worker tests; native timer pending |
| Offline operation | Local models, SQLite, vendored Chart.js | Extracted bundle smoke with socket connections disabled |
| High ML accuracy/precision/recall | Reproducible data/model reports, validation-only selection | Actual figures in EVALUATION.md; any <95% remains a shortfall |
| Maintainable handoff | Architecture, API/schema, model/data, setup, test/demo docs and ZIP | Bundle manifest/checksums and clean extraction smoke |

Mocked extension tests do not validate Chrome/Edge installation, service-worker
suspension/restart, real permissions, warning injection or browser restrictions.
Automatic approval review rejected the isolated Edge launch as blocked by policy.
Complete the manual checks in EXTENSION.md before claiming native-browser support
has been validated. No bypass was attempted.

A Safe result is low model-detected risk, not a site-safety certificate. Dataset
metrics measure historical binary labels; the Suspicious review band is not a
separately labeled class. Popularity-assisted URL models carry temporal/source
bias. Warning timing is after navigation and cannot prevent initial page loading.
