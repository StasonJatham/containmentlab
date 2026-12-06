# ContainmentLab

See [SKILL.md](SKILL.md) for running the collector, packaging releases, and evaluating agents.

## Goal

Produce reproducible, evidence-grounded training and held-out evaluation datasets for incident-response agents and models. Keep ordered, observed behavior and filterable scenario tags. Preserve useful single-event baselines and richer session timelines. Deduplicate near-identical cases, keep behavior families in one split, and check references against the visible evidence before exporting. Use the dataset card and versioned schema to communicate coverage and limitations.

Train agents to detect suspicious behavior, reconstruct the observed sequence, and decide when to investigate, escalate, or recommend a proportionate containment action under a stated policy. For each decision point, provide only evidence available by that time. Score evidence citations, false interventions, time to justified escalation, and whether the proposed action fits the policy. Include ambiguous and single-event cases where further observation is appropriate.

The primary benchmark is an acting incident-response agent. It receives a SIEM alert, retrieves evidence and asset context, preserves evidence, follows SOAR permissions, executes a defensive action in a controlled environment and verifies the result. Treat static triage as a supporting task. Report observed source telemetry, exercise assumptions and measured exercise outcomes separately.

### Evidence for intervention cases

- Preserve event order, source, UTC or case-relative time at the sensor's actual precision, intervals, outcomes, and known gaps. Mark missing evidence and uncertain ordering. Link cross-sensor events only when evidence supports the link.
- The agent receives only the dataset. Every task must contain the evidence it requires. Embed reviewed static reports with the linked event number, hash, format, and size. Mark missing reports explicitly and never expect an agent to retrieve a file from the honeypot or infer its contents from a transfer. Keep captured scripts, binaries, credentials, and executable payloads out of public releases. The pipeline never executes captured files.
- Distinguish observed events from inferred behavior, simulated environment details, and policy-derived recommendations. Provide asset context, action permissions, and escalation rules for containment tasks. Claim a containment outcome only when the evidence records it.

## Architecture

- Implement the pipeline in Rust. Keep shell launchers thin. Do not add Python, parallel legacy implementations, or unused compatibility paths. Preserve existing dataset IDs, split assignments, and stored data when refactoring.
- Read T-Pot Elasticsearch over verified SSH using the remote loopback endpoint and the existing server tools. Do not install a sensor, agent, or service on T-Pot or expose Elasticsearch.
- Keep collection, normalization, selection, storage, dataset validation, export, and CLI concerns separate. Keep sanitized telemetry temporarily and retain curated snapshots and stable split assignments.
- Read deployment hosts, ports, and index settings from `.env` or environment overrides. Keep example values in `.env.example`. Keep application secrets in the ignored local `.env`. Use OpenSSH's existing identity and host-key configuration. Keep secrets out of source, examples, logs, manifests, and datasets.
- Keep the CLI discoverable and readable, with strong defaults, color on a terminal, and plain headless output for schedulers.
- Ship schema-checked training and evaluation exports ready for Hugging Face. Keep benchmark answer keys private when the evaluation must stay blind.
- Keep recurring exports and publication unattended. Gate uploads on reproducible package and benchmark checks. Report evidence coverage and missing labels without depending on an agent or manual review for each release.

## Ponytail rules

- When an audit, test, or user report confirms a defect within scope, fix its root cause in the pipeline, CLI, grader, or documentation. Verify the fix through the affected entry point, regenerate affected local exports when applicable, and report the result. If progress depends on unavailable evidence, access, or a decision outside scope, finish the independent fixes and state the exact blocker. Keep data gaps visible and use additional verified evidence to close them.
- Delete unused code. Reuse an existing implementation, the standard library, or a maintained, widely used library before writing custom infrastructure. Introduce abstractions only when they solve a current problem.
- Measure realistic workloads before optimizing. Prefer less I/O, bounded pages and batches, buffered streams, reused allocations, and borrowed values. Measure CPU, elapsed time, memory, or disk writes as applicable. Preserve correctness and output stability.
- Maintain strict Rust types at data boundaries and explicit error handling. Use `./check` for formatting, Clippy, release tests, and dependency auditing. Add focused regression tests for changed behavior.
