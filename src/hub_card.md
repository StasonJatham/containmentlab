# ContainmentLab T-Pot Incident Response Dataset

Training examples for agents that investigate security alerts, decide when to
contain activity, and verify the outcome. The evidence comes from observed
[T-Pot honeypot](https://github.com/telekom-security/tpotce) events processed by
[ContainmentLab](https://github.com/StasonJatham/containmentlab).

## What is included

| Configuration | Contents | Use |
| --- | --- | --- |
| `response` | Chat examples with timelines and reference decisions | Train structured incident-response decisions and evidence citations |
| `exercise_trajectories` | Initial alerts, reference tool calls, tool results, and sandbox scores | Train agents to investigate, obtain approval, contain activity, and verify the outcome |
| `observed_evidence` | Sanitized T-Pot event records with case-relative timestamps, coverage flags, and file hashes when recorded | Build structured evidence inputs and measure what an agent could see at a given time |

File observations contain metadata only. The public dataset excludes raw
scripts, binaries, payload bytes, and unsanitized commands. The manifest
reports coverage of static file reports for each release.

Files are gzip-compressed JSONL. Trajectories are generated deterministically
from observed evidence and an exercise policy. Authorization can be modeled.
Paired trajectories test decisions with full and partial evidence. Group
trajectory variants by `metadata.behavior_family` when resplitting the data.
Containment scores measure effects on local sandbox services. The interactive
holdout and its answer keys stay with the evaluator.

Use the [open development benchmark](https://huggingface.co/datasets/Meow23423432/containmentlab-tpot-ir-benchmark)
to score an agent on separate SIEM/SOAR exercises. Keep the evaluator's scores
and fixture labels out of the model's input. Sensor coverage varies. For
production evaluation, use independent incidents with verified outcomes.

The public split contains curated training cases. The release reserves
evaluation cases and excludes related behavior families to reduce leakage.

New releases are planned weekly as distinct observations become
available. Releases contain the cumulative curated training data. Pin the
Hub commit or record the release number for reproducibility.
`manifest.json` contains coverage, release metadata, and file checksums.
