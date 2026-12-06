<img src="assets/containmentlab.png" width="96" height="96" alt="ContainmentLab icon">

# ContainmentLab

Build incident-response training data and executable SIEM/SOAR exercises from T-Pot telemetry. The Rust CLI reads Elasticsearch over SSH, curates reproducible releases, and measures defensive actions against controlled local services. [Synthetic examples](examples/README.md) · [Agent skill](SKILL.md)

## Build from source

For a public GitHub checkout, use the bootstrap for your platform. It installs
the local prerequisites, builds from source, and creates `.env` from the template.

**macOS or Linux**

```sh
bash -o pipefail -c "curl -fsSL --proto '=https' https://raw.githubusercontent.com/StasonJatham/containmentlab/main/scripts/setup.sh | sh"
```

**Windows PowerShell** (uses WSL 2)

```powershell
& ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/StasonJatham/containmentlab/main/scripts/setup.ps1).Content))
```

Complete any macOS Command Line Tools prompt or Windows restart, then rerun the
same command. The default checkout is `~/Code/containmentlab`.

### Manual build

Install Rust 1.96 or newer with [rustup](https://rustup.rs/). Supported build environments:

| Platform | Prerequisites |
| --- | --- |
| macOS ARM64 | Run `xcode-select --install`, then `brew install sqlite pkgconf` and `export PKG_CONFIG_PATH="$(brew --prefix sqlite)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"`. |
| Linux x86-64 | On Debian 13 or Ubuntu 26.04, run `sudo apt install build-essential pkg-config libsqlite3-dev openssh-client`. SQLite development files must be at least 3.45.3. |
| Windows x86-64 | Install Ubuntu 26.04 in [WSL 2](https://ubuntu.com/wsl/docs/latest/howto/install-ubuntu-wsl2/). Install Rust and follow the Linux steps inside Ubuntu. |

`./containmentlab` builds the locked release binary on first use and after source changes. To build explicitly, run `cargo build --release --locked`.

## First run

Edit `.env` (copy `.env.example` first if you built manually). Set `TPOT_SSH_HOST` to your SSH alias or `user@host` and check the Elasticsearch settings against your T-Pot deployment. Use OpenSSH's pinned host key and existing credentials.

```sh
./containmentlab
./containmentlab release v0.1.0
```

The first command collects, exports and expires old cache rows. The second builds a complete local release. Use `./containmentlab export` to rebuild from the cache offline, or `./containmentlab --headless` from cron. Options are listed under each command's `--help`. Advanced tuning stays in `.env`.

## Run the SIEM/SOAR benchmark

```sh
./containmentlab grade exercise releases/v0.1.0
./containmentlab exercise releases/v0.1.0 HELD_OUT_ID
```

The first command verifies the reference and naive baselines and reports results by source sensor. To score model behavior, append a JSONL file with one `{"id":"…","calls":[…]}` record per exercise. The grader executes the calls and computes the result from the sandbox state.

For an interactive evaluation, the evaluator reads IDs from `replay/private/exercise-holdout.jsonl`. Start the second command with an ID, give the agent only the alert and tool responses, and send one JSON tool call per line. Keep the fixture and final score outside the agent context.

Honeypot events supply observed evidence. Exercise policy supplies modeled authorization and asset context. Isolation stops an established loopback session and blocks reconnection. Scoped containment additionally checks that a legitimate session and fresh connections to the same service work. The grader also checks an unrelated service and the preserved evidence digest. These are measured exercise outcomes.

## Prepare a Hugging Face release

`release VERSION` creates `releases/VERSION/hub/` for upload and `releases/VERSION/replay/private/` for evaluation. Versions are immutable. A series retains its UTC holdout cutoff. Pin an exact release for comparisons.

The Hub package includes clean JSONL training and test rows, tool trajectories, a card, schema and checksummed manifest. Use `--train-only` to keep test inputs private. Supply both `--license-id` and `--license-file` for an approved license. Until then the package is a draft. Upload only `hub/` after review.

## Optional evidence and checks

Use the paths in [.env.example](.env.example) to attach reviewed static file reports, verified case attestations or an approved artifact denylist. The Glutton catalog contains verified SHA-256 filenames and byte counts in TSV. [Replay inputs and validation](src/replay.rs) · [Measurement format](src/outcomes.rs)

Use `./check` for formatting, Clippy, release tests and RustSec. Install the audit tool with `cargo install cargo-audit --version 0.23.0 --locked`.
