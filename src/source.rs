//! Advance the persisted cursor after each complete, read-only SSH collection window.
use crate::elastic::Session;
use crate::options::Options;
use crate::storage::setting;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn timestamp(epoch: i64) -> Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(epoch)?.format(&Rfc3339)?)
}

pub fn sync(db: &mut Connection, args: &Options) -> Result<()> {
    let remote = args.remote()?;
    let host = setting(db, "sensor")?;
    if let Some(host) = host {
        ensure!(
            host == remote.host,
            "state directory belongs to another SSH target"
        );
        let endpoint = setting(db, "endpoint")?
            .context("cache is missing its source endpoint metadata; use a new state directory")?;
        let (port, index): (u16, String) = serde_json::from_str(&endpoint)?;
        let expected_host = remote.elastic_host.to_string();
        ensure!(
            port == remote.elastic_port
                && index == remote.index_pattern
                && setting(db, "elastic_host")?.is_none_or(|value| value == expected_host)
                && setting(db, "ssh_port")?.is_none_or(|value| value == ssh_port(remote)),
            "state directory belongs to another connection configuration"
        );
    }
    let cutoff = OffsetDateTime::now_utc()
        .unix_timestamp()
        .saturating_sub(args.delay.saturating_mul(60));
    let floor = cutoff.saturating_sub(args.retention_days.saturating_mul(86400));
    let initial = cutoff.saturating_sub(args.lookback.saturating_mul(3600));
    let origin = setting(db, "origin")?
        .map(|s| s.parse::<i64>())
        .transpose()?
        .unwrap_or(initial)
        .max(floor);
    let mut frontier = setting(db, "watermark")?
        .map(|s| s.parse::<i64>())
        .transpose()?
        .unwrap_or(origin);
    let mut start = frontier
        .saturating_sub(args.overlap.saturating_mul(60))
        .max(origin);
    let tx = db.transaction()?;
    let endpoint = serde_json::to_string(&(remote.elastic_port, &remote.index_pattern))?;
    tx.execute(
        "INSERT OR REPLACE INTO settings VALUES ('sensor',?),('origin',?),('endpoint',?),('elastic_host',?),('ssh_port',?)",
        params![remote.host, origin.to_string(), endpoint, remote.elastic_host.to_string(), ssh_port(remote)],
    )?;
    tx.commit()?;
    let session = Session::new(args)?;
    while start < cutoff {
        let end = (start + 3600).min(cutoff);
        args.log(
            "SYNC",
            &format!(
                "{} → {} via {}",
                timestamp(start)?,
                timestamp(end)?,
                remote.host
            ),
        );
        let count = session.collect(db, &timestamp(start)?, &timestamp(end)?)?;
        frontier = frontier.max(end);
        db.execute(
            "INSERT OR REPLACE INTO settings VALUES ('watermark',?)",
            [frontier.to_string()],
        )?;
        args.log("SYNC", &format!("{count} new events committed"));
        start = end;
    }
    Ok(())
}

fn ssh_port(remote: &crate::options::Remote) -> String {
    remote
        .ssh_port
        .map_or_else(String::new, |port| port.to_string())
}
