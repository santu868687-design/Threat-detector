# Page identity verification — 2 December 2026

Backend 1.8.0 and extension 1.7.0 add an identity rule and automatic threat evidence
refresh. The existing models and their historical metrics have not been replaced.

## Functional verification

| Check | Observed result |
| --- | --- |
| Python suite | 92 passed |
| JavaScript suite | 50 passed |
| Controlled real Edge page extraction | 8 cases passed |
| Live OpenPhish download | 300 unique valid records imported into an isolated test database |
| Three sampled downloaded URLs | 3 exact Dangerous reputation matches; no target sites visited |
| Release model loading | Passed, including packaged experimental page model |
| Firefox package | Unsigned package built; signing/native installation not tested in this change |

Controlled browser pages cover three custom-domain password clones claiming
Microsoft, PayPal and Google, an official Microsoft login, a normal ChatGPT page,
a hidden password field, multi-brand OAuth options and a brand-name substring.
The browser runs the actual extraction function. Separate paired API tests verify
that a low-risk custom-domain result is promoted to 75 while an official domain
is not promoted by this rule. Existing tests verify warning, blocking policy,
stale-document protection and the ten-second continuation delay in a browser-API
harness. A native installed-extension test on Render/mobile is still pending.

## Static archive audit

The unchanged `page-identity-v1` rule was audited across all available mapped
CompPhish captures, without executing scripts or visiting captured sites.
This is a rule-only static proxy across the corpus, not an independent held-out
combined-model benchmark. HTML attributes approximate password visibility; CSS,
layout, JavaScript and rendered heading visibility are unavailable. Duplicate or
related pages are not grouped here. No threshold fitting was performed.

| Rule-only result | Count |
| --- | ---: |
| Phishing captures flagged (TP) | 22 |
| Benign captures flagged (FP) | 0 |
| Phishing captures not flagged (FN) | 7,164 |
| Benign captures not flagged (TN) | 8,054 |
| Total | 15,240 |

Observed rule-only precision is 22/22 (100% on those 22 triggers); recall is
22/7,186 (0.306%). That small trigger count does not establish 100% precision
in deployment. The rule deliberately covers a narrow class of visible branded
password impersonation. It cannot replace the URL/page models or reputation
feeds. No new combined-system precision/recall result is claimed, and the user's
95% target has not been established by this change.

The live feed sample establishes that provider data is downloaded and matched
correctly. It is not an accuracy experiment: importing provider URLs and then
looking them up is not independent evidence of generalization to unknown threats.

## Reproduce

See [PAGE_IDENTITY.md](PAGE_IDENTITY.md) for commands, behavior and limitations.
Generated local outputs are `instance/page-identity-browser.json` and
`instance/page-identity-archive.json`. Raw captures and threat feed URLs are not
committed or redistributed.
