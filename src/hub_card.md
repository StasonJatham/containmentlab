# ContainmentLab T-Pot Incident Response Dataset

Training examples for agents that investigate security alerts, decide when to
contain activity, and verify the outcome. The evidence comes from observed
[T-Pot honeypot](https://github.com/telekom-security/tpotce) events processed by
[ContainmentLab](https://github.com/StasonJatham/containmentlab).

| Configuration | Contents |
| --- | --- |
| `response` | Chat examples with a timeline and a reference decision |
| `exercise_trajectories` | An initial alert, tool calls, results, and sandbox scores |
| `observed_evidence` | Typed event records with case-relative timestamps and coverage flags |

Files are gzip-compressed JSONL. Trajectories are generated deterministically
from observed evidence and an exercise policy. Authorization can be modeled.
Paired trajectories test decisions with full and partial evidence. Group
trajectory variants by `metadata.behavior_family` when resplitting the data.
Containment scores measure effects on local sandbox services. The interactive
holdout and its answer keys stay with the evaluator.

Use this dataset to train or test evidence-grounded incident response under a
stated policy. Sensor coverage varies. Compare models on a fresh holdout if
they have seen earlier versions. For production evaluation, use independent
incidents with verified authorization and outcomes.

New releases are planned weekly as distinct observations become
available. Releases contain the cumulative curated training data. Pin the
Hub commit or record the release number for reproducibility.
`manifest.json` contains coverage, release metadata, and file checksums.
