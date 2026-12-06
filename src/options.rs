use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};

const MAX_DAYS: i64 = 36_600;

#[derive(Debug, Parser)]
#[command(
    name = "containmentlab",
    version,
    about = "Collect T-Pot telemetry and build incident-response datasets.",
    after_help = "Without a command, run once. Configure SSH and advanced defaults in .env."
)]
pub struct Cli {
    /// Use plain progress logs
    #[arg(long, global = true)]
    pub headless: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Fetch over SSH, export, and expire old cached events
    Run {
        #[command(flatten)]
        options: Collect,
    },
    /// Fetch over SSH into the local cache
    Sync {
        #[command(flatten)]
        options: Fetch,
    },
    /// Export from the cache offline
    Export {
        #[command(flatten)]
        options: Local,
    },
    /// Fetch regularly and export daily
    Watch {
        #[command(flatten)]
        options: Collect,
    },
    /// Build a local replay and Hugging Face package together
    Release(Release),
    /// Upload a reviewed training release to Hugging Face
    Publish(Publish),
    /// Grade predictions or independent exercise measurements
    Grade {
        #[command(subcommand)]
        mode: Grade,
    },
    /// Run one SIEM/SOAR exercise over JSON Lines
    Exercise { release: PathBuf, id: String },
}

#[derive(Clone, Debug, Default, Args)]
pub struct Local {
    /// Use a different local cache
    #[arg(long)]
    pub state: Option<PathBuf>,
    /// Save a named export (watch uses this as its export directory)
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Default, Args)]
pub struct Collect {
    #[command(flatten)]
    pub fetch: Fetch,
    /// Save a named export (watch uses this as its export directory)
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Default, Args)]
pub struct Fetch {
    /// Use a different local cache
    #[arg(long)]
    pub state: Option<PathBuf>,
    /// Limit the first import to this many hours
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..=MAX_DAYS * 24))]
    pub lookback: Option<i64>,
}

#[derive(Debug, Args)]
pub struct Release {
    /// Immutable release version
    pub version: String,
    /// Source snapshot (defaults to the configured cache's current export)
    #[arg(long)]
    pub snapshot: Option<PathBuf>,
    /// Release series directory (defaults to releases in the project)
    #[arg(long)]
    pub directory: Option<PathBuf>,
    /// First held-out UTC day, YYYYMMDD, when establishing this release series
    #[arg(long)]
    pub holdout_from: Option<String>,
    /// Approved Hub dataset license ID
    #[arg(long, value_enum, requires = "license_file")]
    pub license_id: Option<crate::hub::License>,
    /// Full text of the approved dataset license
    #[arg(long, requires = "license_id")]
    pub license_file: Option<PathBuf>,
    /// Keep evaluation prompts private too
    #[arg(long)]
    pub train_only: bool,
}

#[derive(Debug, Args)]
pub struct Publish {
    /// Immutable local release version
    pub version: String,
    /// Release series directory (defaults to releases in the project)
    #[arg(long)]
    pub directory: Option<PathBuf>,
    /// Validate the local upload package without a token or network access
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Subcommand)]
pub enum Grade {
    /// Execute held-out tool traces, or verify reference and naive baselines
    Exercise {
        release: PathBuf,
        calls: Option<PathBuf>,
    },
    /// Prepare a public development benchmark disjoint from protected releases
    PrepareBenchmark {
        output: PathBuf,
        #[arg(long = "from", required = true)]
        sources: Vec<PathBuf>,
        #[arg(long = "exclude", required = true)]
        protected: Vec<PathBuf>,
    },
    /// Score decisions against a release's private references
    Replay {
        release: PathBuf,
        predictions: PathBuf,
        #[arg(long)]
        ablated: bool,
    },
    /// Score independent containment measurements against a release
    Outcomes {
        release: PathBuf,
        measurements: PathBuf,
    },
    /// Score static triage against a local snapshot
    Triage {
        snapshot: PathBuf,
        predictions: PathBuf,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Job {
    Run,
    Sync,
    Export,
    Watch,
}

#[derive(Clone)]
pub struct Options {
    pub command: Job,
    pub headless: bool,
    pub remote: Option<Remote>,
    pub state: PathBuf,
    pub out: Option<PathBuf>,
    pub lookback: Option<i64>,
    pub delay: i64,
    pub overlap: i64,
    pub page_size: i64,
    pub retention_seconds: i64,
    pub interval: i64,
    pub export_days: i64,
    pub session_grace: i64,
    pub eval_percent: i64,
    pub baseline_limit: i64,
    pub case_limit: i64,
    pub glutton_catalog: Option<PathBuf>,
}

#[derive(Clone)]
pub struct Remote {
    pub host: String,
    pub ssh_port: Option<u16>,
    pub elastic_host: IpAddr,
    pub elastic_port: u16,
    pub index_pattern: String,
}

pub fn project_root() -> Result<PathBuf> {
    match env::var_os("TPOT_PROJECT_ROOT") {
        Some(path) => Ok(fs::canonicalize(path).context("resolve TPOT_PROJECT_ROOT")?),
        None => Ok(env::current_dir()?),
    }
}

fn file_config(path: &Path) -> Result<BTreeMap<String, String>> {
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let mut values = BTreeMap::new();
    for (number, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .with_context(|| format!("{}:{}: expected KEY=value", path.display(), number + 1))?;
        let key = key.trim();
        ensure!(
            !key.is_empty()
                && key.bytes().enumerate().all(|(i, c)| c == b'_'
                    || c.is_ascii_alphabetic()
                    || (i > 0 && c.is_ascii_digit())),
            "{}:{}: invalid key",
            path.display(),
            number + 1
        );
        let value = value.trim();
        let value = [char::from(39), '"']
            .into_iter()
            .find_map(|q| value.strip_prefix(q)?.strip_suffix(q))
            .unwrap_or(value);
        values.insert(key.to_owned(), value.to_owned());
    }
    Ok(values)
}

pub struct Config {
    pub root: PathBuf,
    values: BTreeMap<String, String>,
}

impl Config {
    pub fn load() -> Result<Self> {
        let root = project_root()?;
        let values = file_config(&root.join(".env"))?;
        Ok(Self { root, values })
    }

    pub(crate) fn value(&self, name: &str) -> Option<String> {
        env::var(name)
            .ok()
            .or_else(|| self.values.get(name).cloned())
    }

    fn number(&self, name: &str, default: i64, min: i64, max: i64) -> Result<i64> {
        let Some(value) = self.value(name) else {
            return Ok(default);
        };
        let value: i64 = value
            .parse()
            .with_context(|| format!("{name} must be an integer"))?;
        ensure!(
            (min..=max).contains(&value),
            "{name} must be between {min} and {max}"
        );
        Ok(value)
    }

    pub fn path(&self, name: &str) -> Option<PathBuf> {
        let path = env::var_os(name)
            .map(PathBuf::from)
            .or_else(|| self.values.get(name).map(PathBuf::from))
            .filter(|path| !path.as_os_str().is_empty())?;
        if let Ok(rest) = path.strip_prefix("~")
            && let Some(home) = env::var_os("HOME")
        {
            return Some(PathBuf::from(home).join(rest));
        }
        Some(self.root.join(path))
    }

    pub fn state(&self) -> PathBuf {
        self.path("TPOT_STATE_DIR")
            .unwrap_or_else(|| self.root.join("data"))
    }

    pub fn release_series(&self, override_path: Option<PathBuf>) -> PathBuf {
        override_path
            .or_else(|| self.path("TPOT_RELEASE_DIR"))
            .unwrap_or_else(|| self.root.join("releases"))
    }

    pub fn headless(&self) -> Result<bool> {
        match self
            .value("TPOT_HEADLESS")
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("false" | "0") => Ok(false),
            Some("true" | "1") => Ok(true),
            _ => anyhow::bail!("TPOT_HEADLESS must be true or false"),
        }
    }

    fn remote(&self) -> Result<Remote> {
        let required = |key| {
            self.value(key)
                .with_context(|| format!("set {key} in .env (see .env.example)"))
        };
        let host = required("TPOT_SSH_HOST")?;
        let ssh_port = self
            .value("TPOT_SSH_PORT")
            .map(|port| port.parse::<u16>().context("invalid TPOT_SSH_PORT"))
            .transpose()?;
        ensure!(ssh_port != Some(0), "invalid TPOT_SSH_PORT");
        let elastic_host: IpAddr = required("TPOT_ELASTIC_HOST")?
            .parse()
            .context("TPOT_ELASTIC_HOST must be a loopback IP address")?;
        ensure!(
            elastic_host.is_loopback(),
            "TPOT_ELASTIC_HOST must be a loopback IP address"
        );
        let elastic_port: u16 = required("TPOT_ELASTIC_PORT")?
            .parse()
            .context("invalid TPOT_ELASTIC_PORT")?;
        ensure!(elastic_port != 0, "invalid TPOT_ELASTIC_PORT");
        let index_pattern = required("TPOT_INDEX_PATTERN")?;
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .enumerate()
                    .all(|(i, c)| c.is_ascii_alphanumeric()
                        || c == b'_'
                        || (i > 0 && b".@:-".contains(&c))),
            "invalid SSH host or alias"
        );
        ensure!(
            !index_pattern.is_empty()
                && ![".", ".."].contains(&index_pattern.as_str())
                && index_pattern
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-_*".contains(&c)),
            "invalid Elasticsearch index pattern"
        );
        Ok(Remote {
            host,
            ssh_port,
            elastic_host,
            elastic_port,
            index_pattern,
        })
    }

    pub fn job(&self, command: Job, args: Collect, headless: bool) -> Result<Options> {
        let remote = if command == Job::Export {
            None
        } else {
            Some(self.remote()?)
        };
        let retention_days = self.number("TPOT_RETENTION_DAYS", 7, 1, MAX_DAYS)?;
        let export_days = self.number("TPOT_EXPORT_DAYS", retention_days.min(7), 1, MAX_DAYS)?;
        ensure!(
            export_days <= retention_days,
            "TPOT_EXPORT_DAYS must not exceed TPOT_RETENTION_DAYS"
        );
        Ok(Options {
            command,
            headless,
            remote,
            state: args.fetch.state.unwrap_or_else(|| self.state()),
            out: args.out,
            lookback: match args.fetch.lookback {
                Some(hours) => Some(hours),
                None if self.value("TPOT_LOOKBACK").is_some() => {
                    Some(self.number("TPOT_LOOKBACK", 0, 1, MAX_DAYS * 24)?)
                }
                None => None,
            },
            delay: self.number("TPOT_DELAY", 10, 0, MAX_DAYS * 1440)?,
            overlap: self.number("TPOT_OVERLAP", 45, 1, MAX_DAYS * 1440)?,
            page_size: self.number("TPOT_PAGE_SIZE", 500, 1, 10_000)?,
            retention_seconds: self.number(
                "TPOT_RETENTION_HOURS",
                retention_days * 24,
                1,
                MAX_DAYS * 24,
            )? * 3600,
            interval: self.number("TPOT_INTERVAL", 900, 1, MAX_DAYS * 86400)?,
            export_days,
            session_grace: self.number("TPOT_SESSION_GRACE", 30, 1, MAX_DAYS * 1440)?,
            eval_percent: self.number("TPOT_EVAL_PERCENT", 20, 1, 99)?,
            baseline_limit: self.number("TPOT_BASELINE_LIMIT", 250, 1, i64::MAX / 100 - 1)?,
            case_limit: self.number("TPOT_CASE_LIMIT", 1000, 1, i64::MAX / 100 - 1)?,
            glutton_catalog: self.path("TPOT_GLUTTON_CATALOG"),
        })
    }

    #[cfg(test)]
    pub fn empty(root: &Path) -> Self {
        Self {
            root: root.into(),
            values: BTreeMap::new(),
        }
    }
}

impl Options {
    pub fn remote(&self) -> Result<&Remote> {
        self.remote
            .as_ref()
            .context("remote connection is unavailable for this command")
    }

    pub fn log(&self, phase: &str, text: &str) {
        if self.color_enabled() {
            let color = match phase {
                "ERROR" => 31,
                "READY" => 32,
                _ => 36,
            };
            eprintln!("\x1b[1;{color}m{phase:<10}\x1b[0m {text}");
        } else {
            eprintln!("{phase}  {text}");
        }
    }

    pub fn color_enabled(&self) -> bool {
        !self.headless
            && io::stderr().is_terminal()
            && env::var_os("NO_COLOR").is_none()
            && env::var_os("TERM").is_none_or(|t| t != "dumb")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_flags_for_other_commands() {
        assert!(
            Cli::try_parse_from([
                "honeypot",
                "grade",
                "triage",
                "dir",
                "predictions",
                "--train-only"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["honeypot", "release", "v1", "--page-size", "4"]).is_err());
        assert!(Cli::try_parse_from(["honeypot", "watch", "--headless"]).is_ok());
    }
}
