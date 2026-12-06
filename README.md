<img src="assets/containmentlab.png" width="112" height="112" alt="ContainmentLab icon">

# ContainmentLab

ContainmentLab is a Rust CLI that turns T-Pot telemetry into incident-response training data, held-out replays, and controlled SIEM/SOAR exercises. Collection uses the existing OpenSSH connection and the server’s curl against its Elasticsearch loopback listener. See the [synthetic examples](examples/README.md) for the exported chat rows and tool trajectories, or the [agent skill](SKILL.md) for operational workflows.

## Build from source

Build locally from a source checkout with Rust 1.96 or newer and Cargo. Install
or update the stable toolchain using [rustup](https://rustup.rs/). The CLI links
against SQLite and needs an OpenSSH client on the machine running it.

### macOS on Apple Silicon (ARM64)

Use an ARM64 terminal with [Homebrew](https://brew.sh/). Install the Xcode
Command Line Tools once with `xcode-select --install` and wait for installation
to finish. From the checkout, run:

```sh
brew install sqlite pkgconf
export PKG_CONFIG_PATH="$(brew --prefix sqlite)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cargo build --release --locked
./target/release/containmentlab --help
```

### Linux (x86-64)

On Debian 13 or Ubuntu 26.04, install the build dependencies and run Cargo
from the checkout. On other distributions, install the equivalent packages
with SQLite development files version 3.45.3 or newer.

```sh
sudo apt update
sudo apt install build-essential pkg-config libsqlite3-dev openssh-client
cargo build --release --locked
./target/release/containmentlab --help
```

### Windows (x86-64) via WSL 2

The collector uses Unix filesystem APIs, so build and run it inside WSL 2.
Install Ubuntu from an administrator PowerShell and restart if prompted.
See the [Ubuntu WSL installation guide](https://ubuntu.com/wsl/docs/latest/howto/install-ubuntu-wsl2/).

```powershell
wsl --install -d Ubuntu-26.04
```

Open the Ubuntu terminal, install Rust with rustup **inside Ubuntu**, and put
the source checkout under your Linux home directory, such as
`~/Code/containmentlab`. Follow the Linux build instructions above from
that checkout. Use the Ubuntu terminal for the first run and configure your
T-Pot SSH alias and pinned host key inside WSL.

The release binary is `target/release/containmentlab`. The `./containmentlab`
launcher reuses it and rebuilds it after source changes.

## First run

Configure an SSH alias for your existing T-Pot and verify its pinned host key. On
your collector, from this checkout:

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes my-tpot true
cp .env.example .env
# Edit TPOT_SSH_HOST in .env to match my-tpot.
./containmentlab
```

Set `TPOT_SSH_HOST`, `TPOT_ELASTIC_HOST`, `TPOT_ELASTIC_PORT`, and `TPOT_INDEX_PATTERN` in `.env`. The template shows a common T-Pot configuration. Set `TPOT_SSH_PORT` if you need to override the port from your SSH configuration. SSH identity and host verification use OpenSSH configuration.
The first run collects six hours of telemetry and publishes the cumulative dataset
at `snapshots/current`. Later runs resume from the local cache. Command options override environment variables, which override the project `.env`. The file accepts literal
`KEY=value` lines and whole-line comments. Put SSH identities and login ports
in your SSH configuration. Use a separate state directory per T-Pot source.

## Deploy just the client binary

On a compatible build host, `cargo build --release --locked` produces
`target/release/containmentlab`. Copy the binary to the collector with the
required SQLite runtime. The standalone executable takes its project root from
`TPOT_PROJECT_ROOT` or the current directory. This root supplies `.env`, the
default cache and the dataset directory. For example, on a prepared collector:

```sh
TPOT_PROJECT_ROOT="$HOME/tpot-data" /usr/local/bin/containmentlab run --headless
```

## Examples

| Goal | Command |
| --- | --- |
| See commands, defaults and examples | `./containmentlab --help` |
| Sync and build a fresh snapshot | `./containmentlab` |
| Collect without exporting | `./containmentlab sync` |
| Build from the cache without contacting the server | `./containmentlab export` |
| Keep just two days of cached events | `TPOT_RETENTION_DAYS=2 ./containmentlab` |
| Save an additional named release | `./containmentlab export --out ./release-01` |
| Start a separate 48-hour backfill | `./containmentlab run --lookback 48 --state ./data/backfill --out ./snapshots/backfill-01` |
| Poll every 15 minutes and export once per UTC day | `./containmentlab watch` |
| Score predictions and save the JSON report | `./containmentlab grade triage ./release-01 ./answers.jsonl > scores.json` |

Defaults for the cache and snapshots are relative to the project. Explicit paths
are relative to your working directory. Keep using the same cache for a dataset
series so its split assignments persist. Named snapshot destinations must be new.

## Cron and services

`--headless` emits plain progress on stderr. Redirecting stderr also selects plain
output automatically. One-shot commands return a nonzero exit code on failure.
Choose one scheduler per cache. The process account needs the same working
non-interactive SSH alias, pinned host key and credentials as your terminal.

After the first build, schedulers can use the launcher directly. For a
checkout at `$HOME/Code/containmentlab`, this cron entry runs daily at 02:15.

```cron
15 2 * * * "$HOME/Code/containmentlab/containmentlab" run --headless
```

For a Linux systemd user service, save the following as
`~/.config/systemd/user/containmentlab.service`.

```ini
[Unit]
Description=T-Pot dataset collection

[Service]
ExecStart=%h/Code/containmentlab/containmentlab watch --headless
Restart=on-failure
RestartSec=60

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now containmentlab.service
journalctl --user -u containmentlab.service -f
```

## What goes into a case

- Cowrie groups by sensor session ID and labels connections, authentication and
  follow-on activity. Command text becomes a broad operation such as system
  discovery or file-read attempt. Observed file transfers are separate events.
- Heralding groups by its reported session and protocol. A recorded attempt
  alone carries no successful-authentication label.
- Redis, Wordpot, ElasticPot, Glutton, Dionaea, Tanner and Mailoney contribute
  single-event observations. Tanner’s SNARE UUID identifies a sensor.
  The collector does not invent a session from a source IP or port.

Sanitization happens before data leaves the VPS. The collector only emits
allowlisted labels and fields, coarse operation classes, coded IDs and timing.
Credentials, addresses, payloads, raw commands, actual file paths and free
text are excluded. Exported timelines use relative time. They label observed
events, not compromise or command success.

## Outputs

- `train.jsonl` contains chat-style supervised examples under `messages`.
- `eval.jsonl` contains `id`, chat `input`, a structured `reference`, and
  metadata. Pass only `input` to a model.
- `manifest.json` records the ingestion watermark and per-sensor, label and
  split counts.

For scoring, save model answers as one JSON object per line with this shape:

```json
{"id":"<eval case ID>","prediction":{"label":"session_activity","facts":["auth_success","command"],"actions":["identity_discovery"],"next_check":"review_session_transcript","evidence":[1,2]}}
```

```sh
./containmentlab grade triage ./release-01 predictions.jsonl
```

Every snapshot includes a Hugging Face Dataset Card with separate SFT and triage
configurations. Both formats carry filterable case metadata. See dataset-card.md
for the exact deduplication rules, grouping limitations and intended use.
The manifest records scenario coverage, missing evaluation labels and family counts.
Keep the same state database, schema and evaluation percentage across releases to preserve split assignments. Keep held-out evaluation references private.

## Prepare a Hugging Face release

One command builds the replay and prepares its Hugging Face directory from
the configured cache's current export.

```sh
./containmentlab release v0.6.0
```

The version goes under `releases/v0.6.0/`. Only `hub/` is the upload directory.
`replay/private/` contains references and exercise fixtures. An existing version
cannot be replaced. The first release sets the UTC holdout cutoff from the
latest observation day, or from `--holdout-from YYYYMMDD`. Later versions in
the same directory reuse that cutoff. Pass `--directory` for another series
and `--snapshot` to use a named source export. Pin a specific release when
comparing model scores, since a reused cutoff can still admit later cases.

By default the package is a **local review draft**. Once redistribution terms
are approved, pass `--license-id` and `--license-file` for the approved
identifier and full license text. Use `--train-only` if evaluation inputs must
also stay private.

The package contains the Hub Dataset Card, JSONL train and optional test data,
exercise training trajectories, a schema, a checksummed manifest, and the
approved license when supplied. Hub test rows contain inputs only. The scorer
uses the private material from the local replay. Hugging Face supplies Parquet
for supported datasets.

When publishing later, upload the contents of the approved package as **one
commit** in a dataset repository. Replace the previous release files as a set
and remove a previous test file if switching to train-only. Verify the
`response` configuration, split counts, card, and license in the Hub viewer.
Tag the reviewed revision with the release label and cite that revision in
evaluation reports. Preserve the matching private references and source
snapshot separately. The packaging command has no upload step.

[Dataset Cards](https://huggingface.co/docs/hub/datasets-cards) ·
[Split configuration](https://huggingface.co/docs/hub/datasets-manual-configuration) ·
[License metadata](https://huggingface.co/docs/hub/repositories-licenses) ·
[Parquet conversion](https://huggingface.co/docs/dataset-viewer/parquet)

## Incident-response replay

### Run the SIEM/SOAR benchmark

Every new replay export includes supervised tool trajectories in
`share/exercise-train.jsonl` and evaluator-only fixtures in
`private/exercise-holdout.jsonl`. The Hub package exposes the training
trajectories under `exercise_trajectories`.

The evaluator starts the process below. It selects a private fixture ID and
passes the first JSON line to the agent as its alert. The agent sends one
typed JSON tool call per line and receives one result per call. For example,
`{"tool":"query_siem"}` retrieves evidence and
`{"tool":"isolate","asset":"affected"}` applies scoped containment where
authorized. Closing a case requires a classification and a list of cited event
numbers. The evaluator keeps the final score and fixtures outside the model
context. The file paths belong to the evaluator.

```sh
./containmentlab exercise ./releases/v0.6.0 HELD_OUT_ID
```

Exercises separate the observed honeypot timeline from the supplied asset
inventory, authorization and local response conditions. When isolation is
appropriate, the runner closes an existing TCP session and its owned listener,
then verifies whether the connection ended, a new connection is blocked, an
unrelated service remains reachable and evidence retains its digest. Controls
and ambiguous cases require preserving availability. The runner operates on
private loopback sockets. The production honeypot is not part of this harness.

The release includes the offline decision replay as well as the interactive
exercise benchmark.

```sh
./containmentlab grade replay ./releases/v0.6.0 answers.jsonl
```

Predict one object per task. The ID comes from `share/tasks.jsonl`. A submission
looks like `{"id":"<task ID>","prediction":{"action":"investigate","evidence":[2]}}`.
The scorer reports missed interventions, unsupported citations, unnecessary
interventions, unauthorized isolation attempts, and delay on episodes with a
correct cited intervention. Review `private/baselines.json` before using the
benchmark. Use `--ablated` to score predictions for the paired inputs in
`private/ablated.jsonl` against the decision justified by the reduced evidence.
The grader also reports how often the agent repeated the full-evidence decision.
A release whose
manifest reports `evaluation_has_intervention_examples: false` can only test
monitoring, investigation and overreaction in the holdout.

To attach reviewed static file metadata, pass `TPOT_ARTIFACTS=./artifacts.jsonl`.
Each line has `case_id` from the source snapshot, `event` identifying a recorded
transfer, a lowercase SHA-256 `sha256`, integer `size_bytes`, and `format`
(`text`, `script`, `executable`, `archive`, `document`, or `unknown`). The
collector stays SSH-only. The replay exporter validates these links and groups
shared hashes for holdout exclusion. It works with metadata supplied by your
static analysis process.

For Glutton, `TPOT_GLUTTON_CATALOG=./payloads.tsv` links recorded payload hashes
to a local inventory of SHA-256 filenames and byte counts, separated by a tab.
Collect the inventory over the configured SSH connection. The inventory
contains metadata only. An absent hash leaves the report marked missing.
Identical captured hashes participate in split exclusion even when a file
is missing. Manual reports for a Glutton capture must match its recorded hash.
The configured catalog also guides `run` and `export` when selecting new representatives.
Among equivalent observations, selection prefers the latest observation with
a matching file. Published representatives and split assignments stay stable.

The collector carries Cowrie command failures and sensor-reported attempt
and effect signals, Adbhoney command sessions, and ConPot connection and
query events. It uses native session IDs where present. Glutton, Dionaea and
H0neytr4p retain protocol-specific observations without an inferred session
join. A fresh state directory lets you apply an expanded projection to
historical Elasticsearch data while keeping earlier releases reproducible.

The agent receives only the dataset row. Reports are embedded in the task
after their linked transfer becomes visible. A report can include verified
`static_findings` such as `contains_script_text`,
`references_network_location`, `references_local_files`, `references_environment`,
`has_executable_header`, and `has_archive_members`. The `file_evidence` field
distinguishes no transfer, a transfer without a report, partial report
coverage, and reports for all visible transfers. Script and binary contents
are absent from this format. Both release manifests count rows with reports.

`release` builds the upload directory. NIST CSF categories describe
policy responses. MITRE ATT&CK annotations describe mapped observed behavior
with evidence references. Both are kept in private evaluation material where
they might give away the expected answer. Unknown event kinds remain visible
and count as unmapped evidence in the manifest. The T-Pot collector separately
controls which source fields it can safely normalize.

### Verified decisions and measured outcomes

Pass `TPOT_VERIFIED_CASES=reviewed.jsonl` to add independently reviewed cases.
Each item has the source `case_id`, a `note` with `event` and `kind`,
and `attestation_sha256` for the private review record. Use
`confirmed_canary_login` for a verified Cowrie login after excluding operator
tests, or `authorized_control` for a known legitimate exercise declared at
connection time. The exporter checks the event anchors and keeps attestation
digests out of tasks. A confirmed canary login followed by a command can
justify escalation before a transfer.

Pass `TPOT_ARTIFACT_DENYLIST=approved-sha256.txt` for independently verified
prohibited artifacts, one lowercase SHA-256 per line. A matching embedded file
report gains a verified finding. Its paired eval retains the same timeline
and report and removes the verified finding. The grader checks the decision
appropriate to each evidence set.

```sh
./containmentlab grade outcomes ./releases/v0.6.0 ./exercise-measurements.jsonl
```

Give this separate grader measurements from a controlled environment and an
observer independent of the agent. Each JSONL row contains task `id`,
`measurement_sha256` for the archived record, `applied_action`,
`action_elapsed_ms`, a `baseline` probe and an ordered `checks` array with
at least two later probes. Each probe contains `elapsed_ms`,
`target_connected`, `unrelated_service_available` and `evidence_sha256`
for the same retained evidence object. The grader counts a stop when an
eligible isolation disconnects the target in all later probes, the unrelated
service stays available and evidence retains its digest. It separately
reports missing measurements, false isolations and collateral failures.
Elapsed time to the first successful post-action probe is an upper bound
on measured disconnect time. Keep these records with the private benchmark.

[NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) ·
[MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/)

## Operation

The collector uses a point-in-time search with `search_after`, small pages
and bounded retries. SQLite deduplicates events, commits each page and advances
the cursor only after the whole window completes. Subsequent runs rescan the
last 45 minutes for late arrivals. Output includes a configurable settling
delay and session grace. Events later than the overlap can be recovered with
a separate backfill. The default event cache expires after seven days. Expiration runs
on invocation or during watch cycles. SQLite reuses freed pages and compacts after
a purge when at least a quarter of the pages are free.

The cache database also stores the accepted clean rows and their split assignments.
Use the same state directory and evaluation percentage across runs. Repeated observations
are checked against historical IDs, behavior variants and similar sequences. The first
accepted example remains frozen, including its original frequency metadata.
The current release contains the cumulative train and eval files, manifest and dataset card.
The publisher atomically switches the current link and retires the previous managed generation.
Explicit named release copies are yours to retain or remove. A custom state directory uses
its own snapshots/current. Cleanup operates on local files; the VPS retention policy is separate.

Only one process writes to a given state directory. Point `--state` and
`--out` at persistent storage for unattended runs. The tool does not install
a launch agent or train a model.


## Verify a checkout

```sh
cargo install --locked cargo-audit
./check
```

The check verifies formatting, enforces Clippy across all
targets and features, runs release tests and checks the locked dependency tree
against RustSec advisories. Vulnerabilities and advisory warnings fail the check.

The machine-readable row, prediction, timeline and manifest definitions are in
[incident-dataset.schema.json](schemas/incident-dataset.schema.json).


## Verify the checkout

Run `./check` for locked release tests, formatting, Clippy, and dependency auditing.
Install the audit CLI once with `cargo install cargo-audit --version 0.23.0 --locked`.
The GitHub workflow runs the same checks on Debian. It does not publish binaries
or datasets.
