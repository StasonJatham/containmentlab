//! Advance the persisted cursor after each complete, read-only SSH collection window.
use crate::elastic::Session;
use crate::options::Options;
use crate::storage::{number, setting};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn timestamp(epoch: i64) -> Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(epoch)?.format(&Rfc3339)?)
}

pub const PROJECTION: &str = "tpot-evidence-v1";

pub fn ensure_projection(db: &Connection) -> Result<()> {
    let revision = setting(db, "source_projection")?;
    let pristine = revision.is_none()
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM settings WHERE key IN ('origin','watermark'))
             OR EXISTS(SELECT 1 FROM events) OR EXISTS(SELECT 1 FROM clean_cases)",
            [],
            |r| r.get::<_, bool>(0),
        )?;
    ensure!(
        pristine || revision.as_deref() == Some(PROJECTION),
        "cache uses a different source projection; import into a new --state directory for {PROJECTION}"
    );
    Ok(())
}

pub fn sync(
    db: &mut Connection,
    args: &Options,
    mut checkpoint: impl FnMut(&mut Connection, i64) -> Result<()>,
) -> Result<()> {
    let remote = args.remote()?;
    let host = setting(db, "sensor")?;
    if let Some(host) = &host {
        ensure!(
            host == &remote.host,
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
    ensure_projection(db)?;
    let cutoff = OffsetDateTime::now_utc()
        .unix_timestamp()
        .saturating_sub(args.delay.saturating_mul(60));
    let session = Session::new(args)?;
    let (origin, first_available, requested_start) = if let Some(origin) = number(db, "origin")? {
        (
            origin,
            number(db, "source_first_available")?,
            number(db, "source_requested_start")?,
        )
    } else {
        let requested_start = args
            .lookback
            .map(|hours| cutoff.saturating_sub(hours.saturating_mul(3600)));
        let first_available = session.oldest(&timestamp(cutoff)?)?;
        let Some(origin) = first_available.into_iter().chain(requested_start).max() else {
            args.log(
                "IDLE",
                "Elasticsearch has no eligible events before the collection cutoff",
            );
            return Ok(());
        };
        (origin, first_available, requested_start)
    };
    let mut frontier = number(db, "watermark")?.unwrap_or(origin);
    let mut pending = setting(db, "source_pending_window")?
        .map(|value| serde_json::from_str::<(i64, i64)>(&value))
        .transpose()
        .context("invalid incomplete source window in cache")?;
    let mut start = frontier
        .saturating_sub(args.overlap.saturating_mul(60))
        .max(frontier.saturating_sub(args.retention_seconds))
        .max(origin);
    let tx = db.transaction()?;
    let endpoint = serde_json::to_string(&(remote.elastic_port, &remote.index_pattern))?;
    tx.execute(
        "INSERT INTO settings VALUES ('sensor',?),('origin',?),('endpoint',?),('elastic_host',?),('ssh_port',?),('source_projection',?)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE value!=excluded.value",
        params![remote.host, origin.to_string(), endpoint, remote.elastic_host.to_string(), ssh_port(remote), PROJECTION],
    )?;
    for (key, value) in [
        ("source_first_available", first_available),
        ("source_requested_start", requested_start),
    ] {
        if let Some(value) = value {
            tx.execute(
                "INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO NOTHING",
                params![key, value.to_string()],
            )?;
        }
    }
    if host.is_none() || (args.lookback.is_none() && frontier < cutoff - 86400) {
        tx.execute(
            "INSERT INTO settings VALUES ('bootstrap_complete','0') ON CONFLICT(key) DO NOTHING",
            [],
        )?;
    }
    tx.commit()?;
    let overlap_seconds = args.overlap * 60;
    let history_gap = first_available.is_none()
        || requested_start
            .is_none_or(|requested| first_available.is_some_and(|earliest| requested < earliest));
    while pending.is_some() || start < cutoff {
        let span = if cutoff - start > 24 * 3600 {
            (args.retention_seconds / 2).clamp(3600, 6 * 3600)
        } else {
            3600
        };
        let end = if let Some((began, end)) = pending.take() {
            ensure!(
                began >= origin && end > began && began <= frontier && end <= cutoff,
                "incomplete source window is outside the current cutoff"
            );
            start = began;
            end
        } else {
            let end = (start + span).min(cutoff);
            db.execute(
                "INSERT INTO settings VALUES ('source_pending_window',?)",
                [serde_json::to_string(&(start, end))?],
            )
            .context("save source window before collection")?;
            end
        };
        let from = timestamp(start)?;
        let until = timestamp(end)?;
        args.log("SYNC", &format!("{from} → {until} via {}", remote.host));
        let summary = session.collect(db, &from, &until, end).with_context(|| {
            format!("collect window {from} → {until}; resume from the last completed window")
        })?;
        frontier = frontier.max(end);
        let receipt = json!({
            "accepted_by_sensor": summary.accepted,
            "rejected_by_reason": summary.rejected,
            "unidentified_hits": summary.unidentified,
            "auxiliary_limited": summary.auxiliary_limited,
            "auxiliary_omitted_at_least": summary.auxiliary_omitted,
            "excluded_suricata": summary.excluded_suricata,
            "excluded_suricata_exact": summary.excluded_suricata_exact,
            "first_available": first_available,
            "requested_start": requested_start,
            "history_before_first_available_unverified": history_gap,
            "overlap_seconds": overlap_seconds,
            "late_arrival_guaranteed": false,
        });
        let tx = db
            .transaction()
            .context("start completed source window transaction")?;
        tx.execute(
            "INSERT INTO source_windows (projection, start, end, receipt) VALUES (?1,?2,?3,?4)
             ON CONFLICT(projection,start,end) DO UPDATE SET receipt=excluded.receipt",
            params![PROJECTION, start, end, serde_json::to_string(&receipt)?],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO settings VALUES ('watermark',?)",
            [frontier.to_string()],
        )
        .with_context(|| format!("save cursor for completed window ending {until}"))?;
        tx.execute("DELETE FROM settings WHERE key='source_pending_window'", [])?;
        let audit_floor = frontier.saturating_sub(args.retention_seconds.max(7 * 86400));
        tx.execute(
            "DELETE FROM source_windows WHERE projection=?1 AND start<?2",
            params![PROJECTION, audit_floor],
        )?;
        tx.execute(
            "DELETE FROM source_rejections WHERE window_end<?1",
            [audit_floor],
        )?;
        tx.commit().context("commit source receipt and watermark")?;
        let rejected: usize = summary.rejected.values().sum();
        if rejected != 0 || summary.unidentified != 0 {
            let reasons = serde_json::to_string(&summary.rejected)?;
            args.log("WARN", &format!(
                "{from} → {until}: skipped {rejected} malformed Elasticsearch records ({reasons}), {} hits without usable identity",
                summary.unidentified
            ));
        }
        args.log(
            "SYNC",
            &format!("{} new events committed", summary.inserted),
        );
        checkpoint(db, frontier)
            .with_context(|| format!("maintain local cache after checkpoint {until}"))?;
        start = end;
    }
    db.execute(
        "INSERT INTO settings VALUES ('bootstrap_complete','1')
         ON CONFLICT(key) DO UPDATE SET value='1' WHERE value!='1'",
        [],
    )?;
    Ok(())
}

fn ssh_port(remote: &crate::options::Remote) -> String {
    remote
        .ssh_port
        .map_or_else(String::new, |port| port.to_string())
}
