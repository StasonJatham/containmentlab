//! Collect T-Pot telemetry through SSH and publish audited incident-response examples.
mod behavior;
mod contract;
mod elastic;
mod evidence;
mod exercise;
mod exercise_net;
mod fingerprint;
mod grading;
mod hub;
mod hub_upload;
mod options;
mod outcomes;
mod publish;
mod release;
mod replay;
mod replay_grade;
mod replay_policy;
mod selection;
mod source;
mod storage;

use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use options::{Cli, Collect, Command, Config, Fetch, Grade, Job, Options};
use time::OffsetDateTime;

fn reclaim_at(
    db: &mut rusqlite::Connection,
    args: &Options,
    watermark: i64,
    cutoff: i64,
) -> Result<()> {
    let floor = cutoff - args.retention_seconds;
    let stale: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE observed < ?)",
        [floor * 1000],
        |r| r.get(0),
    )?;
    if stale {
        let clean_until =
            storage::number(db, &format!("clean_until_{}", args.eval_percent))?.unwrap_or_default();
        let mut published = clean_until;
        if clean_until < floor {
            // Publish retained observations before advancing an old cache after downtime.
            let origin =
                storage::number(db, "origin")?.context("missing origin in populated cache")?;
            let mut rescue = args.clone();
            rescue.out = None;
            let previous_cut = clean_until.max(origin);
            rescue.export_days = rescue
                .export_days
                .max((watermark - previous_cut) / 86400 + 1);
            if watermark <= floor {
                rescue.session_grace = 0;
            }
            publish::build(db, &rescue, false).context("publish before cache expiration")?;
            published = watermark - rescue.session_grace * 60;
        }
        let expired =
            storage::expire(db, floor.min(published)).context("expire published cache rows")?;
        args.log("CLEAN", &format!("Expired {expired} cached events"));
    }
    Ok(())
}

fn cycle(args: &Options) -> Result<()> {
    let mut store = storage::Store::open(&args.state)?;
    let db = &mut store.db;
    if args.command != Job::Export {
        source::ensure_projection(db)?;
    }
    if let Some(watermark) = storage::number(db, "watermark")? {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let status = storage::setting(db, "bootstrap_complete")?;
        let historical = status.as_deref() == Some("0")
            || (status.is_none() && args.lookback.is_none() && watermark < now - 86400);
        let cutoff = if args.command == Job::Export || !historical {
            now
        } else {
            watermark
        };
        // Offline exports can run after a long downtime and still preserve old cases.
        reclaim_at(db, args, watermark, cutoff)?;
    }
    if matches!(args.command, Job::Watch | Job::Sync | Job::Run) {
        source::sync(db, args, |db, completed| {
            if args.command != Job::Sync {
                reclaim_at(db, args, completed, completed)?;
            }
            Ok(())
        })
        .context("sync Elasticsearch into local cache")?;
    }
    if args.command != Job::Sync {
        if args.command != Job::Export && storage::number(db, "watermark")?.is_none() {
            return Ok(());
        }
        publish::build(db, args, args.command == Job::Watch)?;
    }
    Ok(())
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Run {
        options: Collect::default(),
    });
    let config = match command {
        Command::Grade { mode } => {
            return match mode {
                Grade::Exercise { release, calls } => {
                    exercise::benchmark(&release::exercise_holdout(&release)?, calls.as_deref())
                }
                Grade::PrepareBenchmark {
                    output,
                    sources,
                    protected,
                } => exercise::prepare(&output, &sources, &protected),
                Grade::Replay {
                    release,
                    predictions,
                    ablated,
                } => replay_grade::grade(
                    &release.join("replay/private/references.jsonl"),
                    &predictions,
                    ablated,
                ),
                Grade::Outcomes {
                    release,
                    measurements,
                } => outcomes::grade(
                    &release.join("replay/private/references.jsonl"),
                    &measurements,
                ),
                Grade::Triage {
                    snapshot,
                    predictions,
                } => grading::grade(&snapshot.join("eval.jsonl"), &predictions),
            };
        }
        Command::Exercise { release, id } => {
            return exercise::run(
                &release::exercise_holdout(&release)?,
                &id,
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            );
        }
        Command::Release(args) => return release::build(&Config::load()?, args),
        Command::Publish(args) => return hub_upload::publish(&Config::load()?, args),
        command => (Config::load()?, command),
    };
    let (config, command) = config;
    let (job, opts) = match command {
        Command::Run { options } => (Job::Run, options),
        Command::Watch { options } => (Job::Watch, options),
        Command::Sync { options } => (
            Job::Sync,
            Collect {
                fetch: options,
                out: None,
            },
        ),
        Command::Export { options } => (
            Job::Export,
            Collect {
                fetch: Fetch {
                    state: options.state,
                    ..Fetch::default()
                },
                out: options.out,
            },
        ),
        _ => anyhow::bail!("invalid collection command"),
    };
    let args = config.job(job, opts, cli.headless || config.headless()?)?;
    if args.color_enabled() {
        eprintln!(
            "\x1b[36m╭───────────────────╮\n│ \x1b[1mHoneypot datasets\x1b[0;36m │\n╰───────────────────╯\x1b[0m"
        );
    }
    loop {
        match cycle(&args) {
            Err(e) if args.command == Job::Watch => args.log("ERROR", &format!("{e:#}")),
            result => result?,
        }
        if args.command != Job::Watch {
            return Ok(());
        }
        args.log("WAIT", &format!("Next sync in {}s", args.interval));
        thread::sleep(Duration::from_secs(u64::try_from(args.interval)?));
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR  {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reclaims_published_rows_before_a_failed_sync_and_preserves_partial_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut options = Config::empty(dir.path()).job(Job::Export, Collect::default(), true)?;
        options.command = Job::Sync;
        options.remote = Some(options::Remote {
            host: "test-target".into(),
            ssh_port: None,
            elastic_host: "127.0.0.1".parse()?,
            elastic_port: 12345,
            index_pattern: "test-*".into(),
        });
        options.state = dir.path().to_owned();
        options.retention_seconds = 86400;
        let old = OffsetDateTime::now_utc().unix_timestamp() - 3 * 86400;
        let store = storage::Store::open(dir.path())?;
        // A conflicting target fails before any networking. The later page lacks a checkpoint.
        store.db.execute("INSERT INTO settings VALUES ('sensor','different-host'),('origin',?),('watermark',?),('clean_until_20',?),('bootstrap_complete','1'),('source_projection',?)",
            rusqlite::params![old.to_string(), (old + 1).to_string(), (old + 1).to_string(), source::PROJECTION])?;
        store.db.execute("INSERT INTO events VALUES ('old','old',?,0,'Cowrie','ssh','connect',NULL,NULL),('partial','partial',?,0,'Cowrie','ssh','connect',NULL,NULL)",
            rusqlite::params![old * 1000, (old + 2) * 1000])?;
        drop(store);
        let err = cycle(&options)
            .err()
            .context("expected mismatched source")?;
        anyhow::ensure!(format!("{err:#}").contains("another SSH target"));
        let store = storage::Store::open(dir.path())?;
        let remaining: String =
            store
                .db
                .query_row("SELECT group_concat(id) FROM events", [], |row| row.get(0))?;
        assert_eq!(remaining, "partial");
        Ok(())
    }
}
