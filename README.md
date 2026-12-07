<img src="assets/containmentlab.png" width="96" height="96" alt="ContainmentLab icon">

# ContainmentLab

Turn T-Pot telemetry into datasets for training and evaluating incident-response agents. ContainmentLab runs on your workstation, reads Elasticsearch through SSH, and builds local training data and executable SIEM/SOAR exercises. Your T-Pot needs no additional agent. [Example output](examples/README.md)

[Training dataset](https://huggingface.co/datasets/Meow23423432/containmentlab-tpot-ir) · [Open development benchmark](https://huggingface.co/datasets/Meow23423432/containmentlab-tpot-ir-benchmark)

Use the training dataset for incident-response decisions, tool use, and reconstruction of sanitized T-Pot timelines. File observations expose metadata such as SHA-256 hashes. The open benchmark scores evidence use, containment timing, and service availability in a local sandbox. See each dataset card for counts and coverage.

## Quickstart

### 1. Build from source

On macOS ARM64 or Linux x86-64, open a terminal with Git. On Windows x86-64, run `wsl --install -d Ubuntu-26.04` in PowerShell, then open Ubuntu and use its terminal for the remaining steps.

Use Git credentials with access to this repository. If you already have a checkout, start with the setup command from its root.

```sh
git clone https://github.com/StasonJatham/containmentlab.git
cd containmentlab
CONTAINMENTLAB_DIR="$PWD" sh scripts/setup.sh
```

Setup installs local dependencies, builds the Rust CLI, and creates `.env`. If macOS prompts for Command Line Tools, finish installing them and rerun setup.

### 2. Connect your T-Pot

Use the T-Pot host that runs Elasticsearch. Add an alias to your local `~/.ssh/config` and replace the example values with your host, management SSH port, OS username, and key path. If your key has a passphrase, load it into your SSH agent before running the collector. [T-Pot SSH access](https://github.com/telekom-security/tpotce#ssh)

```sshconfig
Host my-tpot
    HostName tpot.example.com
    Port 64295
    User your-os-user
    IdentityFile ~/.ssh/your-key
```

Connect once with `ssh my-tpot` and verify the host-key fingerprint against a trusted source before accepting it. Then run this check from your workstation. It should list indices whose names start with `logstash-`.

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes my-tpot \
  'curl -fsS --noproxy "*" "http://127.0.0.1:64298/_cat/indices/logstash-*?h=index"'
```

Set these values in ContainmentLab's `.env`. Change the loopback address, port, or index pattern if the check for your deployment uses different values. Keep Elasticsearch bound to loopback. [T-Pot Compose](https://github.com/telekom-security/tpotce/blob/master/docker-compose.yml) · [Logstash index configuration](https://github.com/telekom-security/tpotce/blob/master/docker/elk/logstash/dist/logstash.conf)

```dotenv
TPOT_SSH_HOST=my-tpot
TPOT_ELASTIC_HOST=127.0.0.1
TPOT_ELASTIC_PORT=64298
TPOT_INDEX_PATTERN=logstash-*
```

### 3. Collect and check the result

```sh
./containmentlab
cat snapshots/current/manifest.json
```

The first run scans retained events supported by the collector. Later runs resume from the saved checkpoint and deduplicate late arrivals. Look for `READY` in the output and check the manifest for the source watermark and train/eval counts.

When upgrading an existing collector to searchable evidence, start a fresh state directory for the new projection and checkpoint scope. Clear `TPOT_LOOKBACK` from your environment and `.env` to scan from the earliest retained evidence.

```sh
./containmentlab run --state data/evidence-v1 --out snapshots/evidence-v1
```

Review the new snapshot's `collection.json` coverage and verify recovery before switching your scheduled collector to the new state. Elasticsearch retention limits how much history the wider projection can recover.

If SSH asks for a password, check your key and SSH agent. If the index check fails, verify the Elasticsearch binding and index names on your T-Pot. If collection reports `IDLE`, check whether Logstash has indexed eligible events.

## Run regularly

Schedule `/absolute/path/to/containmentlab/containmentlab --headless` from cron or a service under the same local account whose SSH access you verified. Keep the same state directory across runs. For another T-Pot, assign a separate `TPOT_STATE_DIR`. See [`.env.example`](.env.example) for settings and `./containmentlab --help` for commands.

## Prepare a Hugging Face release

```sh
./containmentlab release v0.1.0
```

Use `--snapshot snapshots/evidence-v1` to build from the named backfill. The Hub package uses gzip-compressed JSONL for decision rows, exercise trajectories, and typed observed evidence. Searchable releases keep held-out timelines and decision prompts in the local replay package. For publication, supply the approved **dataset** `--license-id` and `--license-file` and upload only `hub/`.

### Weekly updates

Install the official `hf` CLI and set `HF_DATASET_REPO` and a dataset-scoped `HF_TOKEN` in your local `.env`. Run the collector and build a new release after reviewing the data and license.

```sh
./containmentlab --headless
./containmentlab release v0.7.2 --train-only --license-id cc-by-4.0 --license-file DATASET-LICENSE
./containmentlab publish v0.7.2 --dry-run
./containmentlab publish v0.7.2
```

Use a new version each week. The upload sends only the verified training package, creates a private Hub repository if needed, and preserves the visibility of an existing repository. Retry an interrupted upload with the same version. Each release includes the accumulated training set, with the frozen benchmark stored locally.

Publishing checks package integrity and reruns the reference benchmark automatically. See the dataset card for coverage.

Use a new `release --directory` when the benchmark policy or holdout changes.

## License

The software is licensed under [Apache-2.0](LICENSE). The ContainmentLab dataset uses [CC BY 4.0](DATASET-LICENSE).

## Citation

Credit **StasonJatham** when using the data. Copy the versioned BibTeX citation from the generated dataset card. Use [CITATION.cff](CITATION.cff) when citing the software.

## Run the SIEM/SOAR benchmark

```sh
./containmentlab grade exercise releases/v0.1.0
```

The benchmark uses observed T-Pot telemetry and measures session termination and service availability in a local sandbox. See the [agent skill](SKILL.md) for running your own agent against the exercises.

For custom play, take an exercise ID from `replay/private/exercise-holdout.jsonl` and run `./containmentlab exercise releases/v0.1.0 ID`. Connect the agent to stdin and stdout using one JSON object per line. Keep the evaluator score on stderr. A query such as `{"tool":"query_siem","filter":{"entity":"affected","limit":8}}` returns evidence visible at the current replay time. `advance_replay` advances the simulation. The `event_time_replay` clock follows observed timestamps. Source indexing and alert-delivery delays are unknown.

<details>
<summary>Manual build prerequisites</summary>

Install Rust 1.96 or later. On macOS ARM64, install Command Line Tools and run `brew install sqlite pkgconf`. Set `PKG_CONFIG_PATH` to `$(brew --prefix sqlite)/lib/pkgconfig`. On Linux x86-64 or Windows through WSL 2, use Debian 13 or Ubuntu 26.04 and install `build-essential pkg-config libsqlite3-dev openssh-client`. SQLite development files must be version 3.45.3 or later.

From the checkout, run `cargo build --release --locked` and create `.env` from [`.env.example`](.env.example) if it does not exist.

</details>
