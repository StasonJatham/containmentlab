---
name: containmentlab
description: Use ContainmentLab to collect T-Pot telemetry through SSH, build local incident-response dataset releases, or evaluate an agent in a controlled SIEM/SOAR exercise.
---

# ContainmentLab

Work from the repository root. Read [AGENTS.md](AGENTS.md) before editing the project. Check the command-specific help if you need additional options. The launcher builds the locked Rust binary from source. See the [build instructions](README.md#build-from-source) for local dependencies.

## Collect or rebuild

- For an authorized live collection, use the existing SSH alias and pinned host key. Populate the ignored `.env` from [.env.example](.env.example). Set `TPOT_SSH_HOST`, `TPOT_ELASTIC_HOST`, `TPOT_ELASTIC_PORT`, and `TPOT_INDEX_PATTERN` for the deployment. Keep the Elasticsearch endpoint on the server's loopback interface. The collector uses the server's existing curl through SSH. It requires no additional process on T-Pot.
- Run `./containmentlab --headless` to collect, export, and expire old cached events. Use `sync` for collection alone or `export` to rebuild from the local cache offline. Use a separate `--state` directory for a different source or backfill. The existing cache owns its source identity and split assignments.
- Verify that the export logged a ready snapshot. Check its `manifest.json` for the watermark, split counts, and coverage gaps before reporting results.

## Build a local release

Run `./containmentlab release VERSION`. Use a new version and keep the same release-series directory to retain the UTC holdout cutoff. Use `--snapshot PATH` to select a frozen source snapshot and pin the release when comparing scores. Set any approved artifact inventory or reviewed case files through the optional evidence settings in `.env`. Missing files remain missing evidence.

Use `releases/VERSION/hub/` as the upload package when publication has been authorized. Keep `releases/VERSION/replay/private/` with the evaluator. A package without approved license metadata and text is a local review draft. Keep `.env`, the local cache, raw captures, and private evaluation material out of Git and public dataset packages. See [release preparation](README.md#prepare-a-hugging-face-release).

## Evaluate an agent

- Run `./containmentlab grade exercise RELEASE_DIR` to execute the benchmark baselines. Append a JSONL file of task IDs and tool calls to score an agent through the same sandbox. Run `./containmentlab grade replay RELEASE_DIR PREDICTIONS.jsonl` for decision scoring. Use `grade outcomes RELEASE_DIR MEASUREMENTS.jsonl` for separately collected exercise measurements.
- For tool use, the evaluator selects an ID from `RELEASE_DIR/replay/private/exercise-holdout.jsonl` and starts `./containmentlab exercise RELEASE_DIR ID`. Give the agent the first alert and only the tool results it requests. Send one JSON tool call per line to stdin. Keep fixtures and the final score in the evaluator. See the [exercise protocol](README.md#run-the-siemsoar-benchmark) and [synthetic trajectory](examples/exercise.jsonl).
- The agent receives only the dataset and exercise tool results. The exercise works on local loopback services. Distinguish observed Honeypot telemetry, modeled exercise policy, and verified effects on the exercise environment. Report coverage and independent source cases alongside scores.

For Rust changes, run `./check`. The [synthetic examples](examples/README.md) can be shared as demonstrations.
