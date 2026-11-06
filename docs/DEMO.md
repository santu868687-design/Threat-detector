# College demonstration

## Prepare

Start Flask using README.md, confirm the active models in Model performance, and
create two local accounts. Load/pair the extension in the chosen browser. Avoid
real malicious pages and private messages. Record measured results from the active
report, not an earlier experiment. Keep dataset/license notes available for viva.

## Suggested 6–8 minute flow

1. Explain the objective and architecture: one local Flask service, two models,
   SQLite, Chart.js, two clients.
2. Sign in as user A and scan an ordinary URL as text. Show the score/status,
   warning signs and model version. Do not claim that every ordinary URL is Safe.
3. Paste `https://paypal-account-verify.example/login?account=update` into
   the scanner. Release 1.4.1 returned Dangerous at 99.80 for this synthetic
   address. Explain the structural signs and the risk index.
4. Scan a message: “Congratulations! You have won a free cash prize. Call now to
   claim your reward.” Contrast with “See you at lunch tomorrow.” Show actual
   outputs; do not hardcode the expected labels into the demonstration.
5. Paste a short bulk list containing valid URLs and one invalid line; show both
   persisted successes and the row error. Repeat with a small UTF-8 file if needed.
6. Show dashboard counts, trend/distribution charts, private history and CSV export.
7. Switch to user B and demonstrate that A's records are absent.
8. Open `https://example.org/secure/login/verify-account` with the paired
   extension. The release 1.4.1 API scored the reserved-domain demo address
   Dangerous at 94.18. Show the badge and popup under the default confirmed
   policy. To demonstrate the interstitial and countdown, temporarily enable
   model Dangerous blocking in the isolated demo instance, then restore the
   confirmed-only policy.
9. Explain pattern/model synchronization and demonstrate an observed-pattern edit
   on a controlled configuration if time allows. Show the revision change.
10. Stop the backend briefly and show that the extension reports unavailable.

## Evaluation discussion

Explain accuracy, positive-class precision/recall/F1, false-positive rate and the
confusion matrix. Describe independent domain/template splits and validation-only
selection. Mention the rejected formatting-biased URL experiment as an example of
why a high headline number alone is inadequate.

Explain limits: URL-derived features, historical data, English SMS spam coverage,
after-navigation warnings, server dependency, and no production security guarantee.

Open the domain subgroup audit on Model performance. Contrast
ranked and unranked subsets and explain why a popular domain is not automatically
Safe. The accepted model uses the reference only for audit groups, not prediction.

The [external URL evaluation](EXTERNAL_URL_EVALUATION.md) records the broader
warning benchmark. The supplemental model flagged 82.08% of positive holdout
rows, with a 15.67% benign false-positive rate. Keep those figures separate from
the older phishing-only evaluation and the ten-record URLhaus replay.
