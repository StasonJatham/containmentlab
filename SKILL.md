---
name: containmentlab
description: Use ContainmentLab to collect T-Pot telemetry through SSH, build local incident-response dataset releases, or evaluate an agent in a controlled SIEM/SOAR exercise.
---

# ContainmentLab

Work from the repository root. Read [AGENTS.md](AGENTS.md) before editing the project. Check the command-specific help if you need additional options. The launcher builds the locked Rust binary from source. See the [build instructions](README.md#1-build-from-source) for local dependencies.

## Collect or rebuild

- For an authorized live collection, use the existing SSH alias and pinned host key. Populate the ignored `.env` from [.env.example](.env.example). Set `TPOT_SSH_HOST`, `TPOT_ELASTIC_HOST`, `TPOT_ELASTIC_PORT`, and `TPOT_INDEX_PATTERN` for the deployment. Keep the Elasticsearch endpoint on the server's loopback interface. The collector uses the server's existing curl through SSH. It requires no additional process on T-Pot.
- Run `./containmentlab --headless` for the first import and incremental updates. A fresh cache scans all retained supported events unless a lookback limit is set. Subsequent runs resume from the saved checkpoint and deduplicate late-arrival overlap. Use `run` for a historical archive so the tool curates evidence before evicting old cache rows. Use `sync` for collection alone or `export` for an offline rebuild. Use a separate `--state` for a different source.
- To backfill the new evidence projection, clear `TPOT_LOOKBACK` and run `./containmentlab run --state data/evidence-v1 --out snapshots/evidence-v1`. Its checkpoint scope requires a fresh state. Review the coverage and recovery of that generation before switching your scheduled collector. Backfill coverage starts within Elasticsearch retention.
- Verify that the export logged a ready snapshot. Check its `manifest.json` for the watermark, split counts, and coverage gaps before reporting results.

## Build a local release

Run `./containmentlab release VERSION`. Use a new version and keep the same release-series directory to retain its holdout. Set `TPOT_EVAL_SNAPSHOT` to a frozen evaluation snapshot to let fresh training cases qualify before or after its UTC window, with identity, behavior, and artifact overlap checks. Use a newer holdout when testing generalization to future activity. Missing evidence remains explicit.

Use `releases/VERSION/hub/` as the upload package when publication has been authorized. Review typed evidence coverage in its manifest. The `observed_evidence` configuration contains training cases with available evidence. Searchable releases keep held-out timelines and decision prompts with the evaluator. A package without approved license metadata and text is a local review draft. Keep `.env`, the local cache, raw captures, and private evaluation material out of Git and public dataset packages. See [release preparation](README.md#prepare-a-hugging-face-release).

For a weekly update, collect incrementally, build a new licensed release, and run `publish VERSION --dry-run` before `publish VERSION`. The latter delegates the verified training package to the official `hf` CLI. Keep the same destination and use the exact same version when retrying an upload.

## Evaluate an agent

- Run `./containmentlab grade exercise RELEASE_DIR` to execute the benchmark baselines. Append a JSONL file of task IDs and tool calls to score an agent through the same sandbox. Run `./containmentlab grade replay RELEASE_DIR PREDICTIONS.jsonl` for decision scoring. Use `grade outcomes RELEASE_DIR MEASUREMENTS.jsonl` for separately collected exercise measurements.
- Treat authorization as independently reviewed evidence. An `authorized_control` entry in `TPOT_VERIFIED_CASES` cites the connection event and the SHA-256 of `attestations/<sha256>.json` next to that file. Keep both inputs under the ignored `data/` directory. The receipt contains `case_id`, `event`, and the `authorization_record_id` from the independent approval record. Trajectories and benchmarks identify modeled authorizations separately.
- For tool use, the evaluator selects an ID from `RELEASE_DIR/replay/private/exercise-holdout.jsonl` and starts `./containmentlab exercise RELEASE_DIR ID`. Give the agent the first alert and only the tool results it requests. Send one JSON tool call per line to stdin. Keep fixtures and the final score in the evaluator. See the [exercise protocol](README.md#run-the-siemsoar-benchmark).
- Use `query_siem` with a filter, for example `{"tool":"query_siem","filter":{"entity":"affected","limit":8}}`. Pass a returned `next_cursor` back as `cursor` to fetch the next page. Use `advance_replay` to move to later evidence and cite returned event IDs when closing the case. The replay clock follows event time. Report timing in replay time or tool turns, and report real probe measurements separately.
- Pass `kinds` to `advance_replay` to wait for the next matching observation in the affected session. Asset inventory lists the policy's decision event kinds. The benchmark scores containment before the next reliably ordered retained session event when a response window can be measured. Score full and shortened evidence views together and keep their behavior family in one split.
- The agent receives only the dataset and exercise tool results. The exercise works on local loopback services. Distinguish observed honeypot telemetry, modeled exercise policy, and verified effects on the exercise environment. Report coverage and independent source cases alongside scores.

For Rust changes, run `./check`. The [synthetic examples](examples/README.md) can be shared as demonstrations.
