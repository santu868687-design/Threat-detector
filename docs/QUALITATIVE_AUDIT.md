# Qualitative URL audit

Generated 2026-11-03T19:58:51.514089+00:00.

URLs were analyzed as text and were not visited. These examples were inspected
during development and are not a representative or blind accuracy benchmark.

| Scenario | Input | Risk | Status | Model version |
|---|---|---:|---|---|
| Common service root | `https://google.com` | 0.35 | Safe | 20261103T195827Z |
| Common service root | `https://github.com` | 0.44 | Safe | 20261103T195827Z |
| Common service root | `https://www.microsoft.com` | 0.32 | Safe | 20261103T195827Z |
| Documentation example domain | `https://example.com` | 34.09 | Suspicious | 20261103T195827Z |
| Public documentation path | `https://en.wikipedia.org/wiki/Phishing` | 0.05 | Safe | 20261103T195827Z |
| Inert service-name impersonation pattern | `https://google.com.security-check.example/verify` | 99.94 | Dangerous | 20261103T195827Z |
| Digit-substitution pattern; text only | `https://g00gle.com` | 71.27 | Dangerous | 20261103T195827Z |
| Documentation IP with sensitive path; text only | `http://192.0.2.1/login/verify-account` | 99.54 | Dangerous | 20261103T195827Z |

IANA maintains example.com for documentation ([IANA](https://www.iana.org/help/example-domains)).
A high model score on that input is an unexpected false-positive signal for
review, not evidence that IANA is running a phishing site. Popularity, identity
and URL-shape cues do not establish current webpage safety.
