---
pretty_name: T-Pot Incident Response Replay
language: [en]
task_categories: [text-generation]
tags: [incident-response, cybersecurity, evaluation, honeypot]
configs:
- config_name: containment_sft
  default: true
  data_files:
  - split: train
    path: train.jsonl
- config_name: containment_replay
  data_files:
  - split: test
    path: tasks.jsonl
---

# T-Pot incident response replay

These cases present observed honeypot telemetry under hypothetical defensive
asset policies. Decisions cover monitoring, investigation, requesting approval
for isolation, and authorized isolation. References describe the result of the
documented policy. They do not establish compromise or an observed response
outcome. The offline isolation state is a model of tool effects.

Timestamps are relative to the first observed event. The collector does not
have reliable per-event arrival times. Replay uses observed-time visibility
and exposes equal-time events together. A gap may reflect sensor coverage.
All model inputs are contained in the dataset. Optional static artifact
reports are embedded in the task and linked to recorded transfers. The
task explicitly marks missing reports. A transfer alone does not provide
file contents or establish file behavior. The metadata supplier is responsible
for verification.

Training and holdout use a UTC-day boundary, excluding earlier cases related
to the holdout by behavior family, normalized sequence, short sequence overlap,
or supplied artifact digest. A date split does not establish campaign or
deployment independence. Multiple decision points and asset policies from one
session are correlated. Treat independent source cases as the sampling unit.

The manifest records source identity, split sizes, policy coverage and unmapped
evidence. The private release includes references, taxonomy annotations and
paired inputs with transfer evidence removed. Keep that directory private for
blind evaluation. Review distribution rights before uploading.
