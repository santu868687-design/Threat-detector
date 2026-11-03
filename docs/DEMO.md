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
3. Scan an inert URL such as `http://192.0.2.1/login/verify-account`; do not visit
   it. Explain structural signs and that the output is a model estimate.
4. Scan a message: “Congratulations! You have won a free cash prize. Call now to
   claim your reward.” Contrast with “See you at lunch tomorrow.” Show actual
   outputs; do not hardcode the expected labels into the demonstration.
5. Paste a short bulk list containing valid URLs and one invalid line; show both
   persisted successes and the row error. Repeat with a small UTF-8 file if needed.
6. Show dashboard counts, trend/distribution charts, private history and CSV export.
7. Switch to user B and demonstrate that A's records are absent.
8. Show the extension popup and current-tab scan. Keep its paired identity explicit:
   switching web sessions alone does not change extension ownership.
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
