# Documentation and handoff checklist

Status: documents created; implementation verification remains separately recorded. A checked item means the document exists, not that
the implementation has passed verification.

- [x] PROJECT_PLAN.md — confirmed scope, deadline, milestones, model evaluation.
- [x] architecture.md — component flow, implemented structure, identity/data boundaries.
- [x] README.md — purpose, features, quick start, commands, project map.
- [x] docs/SETUP.md — verified Windows setup, exact Python, environment variables,
      dataset/model preparation, offline run, Chrome and Edge installation.
- [x] docs/API.md — implemented endpoints, authentication, request/response examples,
      status codes, input limits, and bulk row errors.
- [x] docs/DATABASE.md — actual schema, relationships, migrations, user ownership,
      deletion, backup/reset instructions.
- [x] docs/DATASETS.md — provenance, download date, licenses, label definitions,
      class balance, deduplication and split method.
- [x] docs/MODEL_CARD.md — model versions, feature sets, training commands,
      score/threshold policy, scope and limitations.
- [x] docs/EVALUATION.md — measured held-out accuracy, precision, recall, F1,
      confusion matrices, false-positive rates, split sizes and reproduction.
- [x] docs/EXTENSION.md — permissions, pairing/revocation, navigation behavior,
      unsupported pages, backend-unavailable behavior and troubleshooting.
- [x] docs/PRIVACY.md — stored inputs, local storage locations, deletion, token
      handling, per-user isolation and limitations of local file access.
- [x] docs/TESTING.md — meaningful test commands and recorded results, including
      cross-user access failures and Chrome/Edge manual checks.
- [x] docs/DEMO.md — short college demonstration, inert examples, expected flows,
      second-user privacy demonstration and explanation of reported metrics.
- [x] docs/MAINTENANCE.md — dependency updates, retraining, version changes,
      score-policy changes and database migrations.

Write remaining documents alongside their implemented features. Replace proposed
names with actual paths; do not invent successful tests or model scores. Keep
essential setup in README and link to deeper documents to avoid conflicting copies.

## Readiness before implementation

- Resolve Python executable/launcher mismatch and verify scientific-package wheels.
- Create an isolated environment and pin tested runtime/training/test dependencies.
- Select licensed datasets suited to URL phishing and English scam-message labels.
- Bundle browser assets locally for a reliable offline demonstration.
- Initialize repository ignores for credentials, local database, and large data.
- No additional plugin/skill installation is necessary at planning time.

## Deadline priorities

Required: login/private history, both scanners, explainable risk, dashboard,
bulk upload, Chrome/Edge warnings, reproducible evaluation and setup/demo docs.
Optional after required flows pass: extra animations, PDF exports, additional
languages, live reputation APIs, installer packaging, and browser-store submission.
