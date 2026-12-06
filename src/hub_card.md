# T-Pot Incident Response Replay

## Dataset description

Incident-response decision tasks with timelines derived from sanitized T-Pot
honeypot events. Asset policies are hypothetical. Training answers are derived
by deterministic rules under those policies. One observed case can produce
several decision points and policy variants.

## Dataset structure

The `exercise_trajectories` configuration contains training traces with an
initial alert, ordered structured tool calls, tool results and a final score.
Honeypot logs supply evidence. The asset policy and authorization record belong
to the controlled exercise. Isolation acts on an owned loopback service and
existing session. The exercise verifies the outcome with a separate probe.
Held-out exercise state stays with the evaluator.

The `response` configuration contains JSONL. Each row has an opaque `id` and
`messages`, an ordered array of `role` and `content` objects. In both splits the
system message gives instructions and the user message contains JSON-encoded
evidence and policy. Training appends an assistant decision. Test inputs end
at the user message. Evaluation answers and evidence ablations are scored
outside the Hub dataset.

The user content includes asset, policy version, sensor, protocol, decision
time, observed event timeline and any available static file reports. The
agent receives only the dataset row. Reports are embedded and linked to
visible transfers. The task explicitly marks missing reports. Times are
relative to the first observed event. The decision cites case-local event
numbers. Captured executable content and authentication secrets are excluded.

## Collection and splits

The source is honeypot telemetry selected into a local replay snapshot. The
pipeline normalizes events, limits near duplicates and separates a UTC holdout
from earlier training data. Earlier cases sharing known behavior, overlapping
short sequences or supplied artifact identities with the holdout are excluded.
The split provides a time holdout. Source cases can still share campaigns or a
deployment. Report uncertainty at case level since decision rows from the same
case are correlated.

## Intended use and limitations

Use this dataset for training, testing and inspecting evidence-grounded
monitoring, investigation and containment decisions under the supplied
policies. Treat the labels as policy references. They do not establish that
an attack succeeded or that a containment action stopped it. Event arrival
times, asset ground truth and incident outcomes may be absent. Monitor
coverage and performance on independently collected data before using results
to justify automated intervention.

## Reproducibility

`manifest.json` records the release version, source digest, policy version,
split counts and SHA-256 checksums. Pin the Hub revision or release tag when
reporting results. For citation, include the dataset title, repository ID and
revision used.
