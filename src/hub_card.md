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

Each data file is gzip-compressed JSONL. The `observed_evidence` configuration
contains one row per covered training case. Event IDs, source, protocol,
and source timestamp precision are retained. Time values are offsets from the
first session millisecond. Rows flag incomplete session or nearby
coverage. A `nearby` relation records time proximity only. The evaluator retains
the typed holdout evidence.

The `response` configuration contains JSONL. Each row has an opaque `id` and
`messages`, an ordered array of `role` and `content` objects. In both splits the
system message gives instructions and the user message contains JSON-encoded
evidence and policy. Training appends an assistant decision. Test inputs end
at the user message. Searchable releases keep those decision test inputs
local because they share cases with the acting holdout. Evaluation answers and
evidence ablations are scored outside the Hub dataset.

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
The split provides a time holdout. A fixed holdout can have training data on
either side of its window. Earlier dataset versions may share observations or
similar case timelines. Use a fresh cohort to evaluate models exposed to those
versions. Report uncertainty at case level since decision rows from the same
case are correlated. Evidence coverage depends on the collector projection
and data retained by Elasticsearch. The evidence collector caps auxiliary
observations per scan window and excludes Suricata.

## Intended use and limitations

Use this dataset for training, testing and inspecting evidence-grounded
monitoring, investigation and containment decisions under the supplied
policies. Treat the labels as policy references. They do not establish that
an attack succeeded or that a containment action stopped it. The exercise
replay clock follows event timestamps. Indexing and alert delivery times, asset
ground truth, and real incident outcomes may be absent. Monitor
coverage and performance on independently collected data before using results
to justify automated intervention. Authorization examples may represent modeled
controls. The holdout and its answer keys stay with the evaluator.

## Reproducibility

`manifest.json` records the release version, source digest, policy version,
split and coverage counts, and SHA-256 checksums. `schema.json` describes
decision rows and `evidence.schema.json` describes typed evidence when included.
Pin the Hub revision or release tag when reporting results. For citation,
include the dataset title, repository ID and revision used.
