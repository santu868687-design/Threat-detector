# Offline domain-popularity reference

The accepted TF-IDF URL model uses this reference only to define evaluation
subgroups. Its predictions do not use ranks or an embedded popularity dictionary.
The rank-assisted model remains a documented experiment, not the default.

Source: [Majestic Million](https://majestic.com/reports/majestic-million),
attributed to Majestic, licensed [CC BY 3.0 Unported](https://creativecommons.org/licenses/by/3.0/).
This project extracts Domain and GlobalRank into a local fitted dictionary and
derives presence/log-rank features; it does not reproduce the other CSV columns.
The public CSV ranks domains
by referring subnets. It does not label them safe or malicious. No per-user URL
lookup or external threat API is used.

Run `python -m ml.download_popularity` before URL training. The downloader records
the date, provider Last-Modified, row count and SHA-256 in data/sources.json. It
reuses a verified local snapshot unless `--refresh` is given. The daily provider
URL changes: retain the exact raw snapshot to reproduce training. Raw data is
excluded from the distribution. In popularity-assisted experiments, the fitted
dictionary is embedded in the model and carries source metadata. The accepted
TF-IDF model needs no dictionary at inference. Both operate fully offline.

Two learned numeric inputs describe presence in the snapshot and log rank. No
allowlist or score override exists. URL paths, query and impersonation features
still reach the classifier. A popular domain can be compromised or host phishing;
an unranked domain can be legitimate. Current reference data applied to historical
labels can encode source/time bias. Overall and ranked/unranked test metrics must
be read together, with no future-blind accuracy claim.

The baseline without this reference is preserved in the v3 baseline bundle and
Git checkpoint 1b63f1b. The completed experiments and final choice are in EXPERIMENTS.md.
