# Follow-up 95% target experiment

The experiment tested whether a second-stage gradient-boosting classifier or a
new cutoff could improve the existing URL and message models. It split the
existing validation data into two sets by group. One set fitted the new
classifier. The other selected the candidate and cutoff. The historical test
partition was used for the final comparison.

| Model | Candidate | Validation F1 |
|---|---|---:|
| URL | Release | 91.64% |
| URL | Threshold tuning | 91.64% |
| URL | Second-stage classifier | 91.59% |
| Message | All three candidates | 98.06% |

Both selections retained the released model. On the historical test partition,
URL accuracy, precision and recall were 91.22%, 90.82% and 88.11%. Message
accuracy, precision and recall were 98.71%, 98.77% and 94.12%. The proposed
95% targets across the three metrics remain unmet.

Run .venv/Scripts/python.exe -m ml.target_experiment with the original datasets
present. The script writes TARGET_EXPERIMENT.json and leaves the deployed model
pointers untouched.
