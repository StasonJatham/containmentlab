//! Durable, bounded projections of observed telemetry for the offline exercise.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const CONTRACT: &str = "tpot-observed-evidence-v1";
pub const FILE: &str = "evidence.jsonl";
pub const COVERAGE_FILE: &str = "collection.json";
pub const SESSION_LIMIT: usize = 96;
const SESSION_TAIL: usize = 24;
const NEARBY_LIMIT: usize = 24;
const CONTEXT_MS: i64 = 120_000;
const ROW_LIMIT: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub enum Relation {
    #[default]
    Session,
    Nearby,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Record {
    pub id: String,
    pub observed_ms: i64,
    pub order: i64,
    pub sensor: String,
    pub protocol: String,
    pub kind: String,
    pub detail: Option<String>,
    pub status: Option<i64>,
    pub relation: Relation,
    #[serde(default)]
    pub source_precision: Option<u8>,
    #[serde(default)]
    pub submillis: Option<u32>,
    #[serde(default)]
    pub session_ref: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub field_state: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct CaseEvidence {
    pub case_id: String,
    pub events: Vec<Record>,
    pub session_truncated: bool,
    pub context_truncated: bool,
    #[serde(default)]
    pub session_end_ms: Option<i64>,
}

impl CaseEvidence {
    pub fn validate(&self) -> Result<()> {
        let safe_id = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        };
        let safe_label = |s: &str| {
            !s.is_empty()
                && s.len() <= 96
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        };
        let mut ids = HashSet::with_capacity(self.events.len());
        ensure!(
            safe_id(&self.case_id)
                && self.session_ids().next().is_some()
                && self.events.len() <= SESSION_LIMIT + NEARBY_LIMIT
                && self.events.iter().all(|e| safe_id(&e.id)
                    && ids.insert(e.id.as_str())
                    && safe_label(&e.sensor)
                    && safe_label(&e.protocol)
                    && safe_label(&e.kind)
                    && e.detail.as_deref().is_none_or(safe_label)
                    && e.session_ref
                        .as_deref()
                        .is_none_or(crate::elastic::valid_sha256)
                    && e.artifact_sha256
                        .as_deref()
                        .is_none_or(crate::elastic::valid_sha256)
                    && e.source_precision.is_none_or(|n| n <= 9)
                    && e.submillis.is_none_or(|n| n < 1_000_000)
                    && (e.relation != Relation::Session
                        || self.session_end_ms.is_none_or(|end| e.observed_ms <= end))
                    && e.field_state.len() <= 12
                    && e.field_state.iter().all(|(k, v)| safe_label(k)
                        && matches!(v.as_str(), "known" | "absent" | "invalid" | "unsupported")))
                && self
                    .events
                    .windows(2)
                    .all(|pair| event_order(&pair[0]) < event_order(&pair[1])),
            "invalid archived evidence case"
        );
        Ok(())
    }

    pub fn session_ids(&self) -> impl Iterator<Item = &str> {
        self.events
            .iter()
            .filter(|e| e.relation == Relation::Session)
            .map(|e| e.id.as_str())
    }

    pub fn without_holdout_context(
        &mut self,
        held: &HashSet<String>,
        window: &std::ops::Range<i64>,
    ) {
        let before = self.events.len();
        self.events.retain(|e| {
            e.relation != Relation::Nearby
                || (!held.contains(&e.id) && !window.contains(&e.observed_ms))
        });
        self.context_truncated |= self.events.len() != before;
    }
}

fn event_order(e: &Record) -> (i64, Option<u32>, i64, &str) {
    (e.observed_ms, e.submillis, e.order, &e.id)
}

fn record(row: &Row<'_>) -> rusqlite::Result<Record> {
    Ok(Record {
        id: row.get(0)?,
        observed_ms: row.get(1)?,
        order: row.get(2)?,
        sensor: row.get(3)?,
        protocol: row.get(4)?,
        kind: row.get(5)?,
        detail: row.get(6)?,
        status: row.get(7)?,
        source_precision: row.get(8)?,
        submillis: row.get(9)?,
        session_ref: row.get(10)?,
        artifact_sha256: row.get(11)?,
        field_state: match row.get_ref(12)?.as_str_or_null()? {
            Some(fields) => serde_json::from_str(fields).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    12,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
            None => BTreeMap::new(),
        },
        relation: Relation::Session,
    })
}

pub fn archive(db: &Connection, percent: i64, case_id: &str) -> Result<()> {
    const SELECT: &str =
        "SELECT e.id,e.observed,e.sequence,e.sensor,e.proto,e.kind,e.detail,e.status,
            s.precision,s.submillis,s.session_ref,s.artifact_sha256,s.field_state";
    let mut group = db.prepare_cached(&format!(
        "{SELECT} FROM events e INDEXED BY events_group_time LEFT JOIN event_source s ON s.id=e.id
        WHERE e.group_id=? ORDER BY e.observed,e.sequence,e.id LIMIT ?"
    ))?;
    let mut events = group
        .query_map(params![case_id, i64::try_from(SESSION_LIMIT + 1)?], record)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let session_truncated = events.len() > SESSION_LIMIT;
    events.truncate(SESSION_LIMIT);
    if session_truncated {
        events.truncate(SESSION_LIMIT - SESSION_TAIL);
        let mut tail = db.prepare_cached(&format!(
            "{SELECT} FROM events e INDEXED BY events_group_time LEFT JOIN event_source s ON s.id=e.id
            WHERE e.group_id=? ORDER BY e.observed DESC,e.sequence DESC,e.id DESC LIMIT ?"
        ))?;
        let tail = tail.query_map(params![case_id, i64::try_from(SESSION_TAIL)?], record)?;
        for event in tail {
            events.push(event?);
        }
    }
    let Some(first) = events.first() else {
        return Ok(());
    };
    let start = first.observed_ms.saturating_sub(CONTEXT_MS);
    let end = events
        .iter()
        .map(|event| event.observed_ms)
        .max()
        .context("missing session end")?;
    let session_end_ms = Some(end);
    // Ambient rows are time neighbors. Grouping and gold labels only use session rows.
    let mut neighbors = db.prepare_cached(&format!(
        "{SELECT} FROM events e INDEXED BY events_time LEFT JOIN event_source s ON s.id=e.id
        WHERE e.observed>=?1 AND e.observed<=?2 AND e.group_id<>?3
        ORDER BY e.observed DESC,e.id DESC LIMIT ?4"
    ))?;
    let mut nearby = neighbors
        .query_map(
            params![
                start,
                end.min(first.observed_ms.saturating_add(CONTEXT_MS)),
                case_id,
                i64::try_from(NEARBY_LIMIT + 1)?
            ],
            record,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let context_truncated =
        nearby.len() > NEARBY_LIMIT || end > first.observed_ms.saturating_add(CONTEXT_MS);
    nearby.truncate(NEARBY_LIMIT);
    for e in &mut nearby {
        e.relation = Relation::Nearby;
    }
    events.append(&mut nearby);
    events.sort_unstable_by(|a, b| event_order(a).cmp(&event_order(b)));
    let evidence = CaseEvidence {
        case_id: case_id.into(),
        events,
        session_truncated,
        context_truncated,
        session_end_ms,
    };
    evidence.validate()?;
    let row = serde_json::to_string(&evidence)?;
    ensure!(
        row.len() <= ROW_LIMIT,
        "case evidence exceeds row size bound"
    );
    db.execute(
        "INSERT INTO case_evidence VALUES(?,?,?) ON CONFLICT(percent,case_id) DO NOTHING",
        params![percent, case_id, row],
    )?;
    Ok(())
}

pub fn write_snapshot(db: &Connection, percent: i64, dir: &Path) -> Result<()> {
    let mut out = std::io::BufWriter::new(File::create(dir.join(FILE))?);
    let mut stmt =
        db.prepare("SELECT evidence_json FROM case_evidence WHERE percent=? ORDER BY case_id")?;
    let mut rows = stmt.query([percent])?;
    while let Some(row) = rows.next()? {
        writeln!(out, "{}", row.get_ref(0)?.as_str()?)?;
    }
    out.flush()?;
    let (audited_windows, auxiliary_limited_windows, windows_omitting_suricata, unidentified_hits) =
        db.query_row(
            "SELECT COUNT(*),
            COALESCE(SUM(json_extract(receipt,'$.auxiliary_limited')),0),
            COALESCE(SUM(json_extract(receipt,'$.excluded_suricata')>0),0),
            COALESCE(SUM(json_extract(receipt,'$.unidentified_hits')),0)
            FROM source_windows",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )?;
    let audit = serde_json::json!({
        "projection": crate::storage::setting(db, "source_projection")?,
        "first_available_unix": crate::storage::number(db, "source_first_available")?,
        "requested_start_unix": crate::storage::number(db, "source_requested_start")?,
        "actual_start_unix": crate::storage::number(db, "origin")?,
        "watermark_unix": crate::storage::number(db, "watermark")?,
        "initial_scan_complete": crate::storage::setting(db, "bootstrap_complete")?.as_deref() == Some("1"),
        "audited_windows": audited_windows,
        "auxiliary_limited_windows": auxiliary_limited_windows,
        "windows_omitting_suricata": windows_omitting_suricata,
        "unidentified_hits_in_receipts": unidentified_hits,
        "late_arrival_guaranteed": false,
        "time_basis": "source_event_time"
    });
    let mut out = std::io::BufWriter::new(File::create(dir.join(COVERAGE_FILE))?);
    serde_json::to_writer_pretty(&mut out, &audit)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Index byte offsets once and decode only the case being exported.
pub struct Sidecar {
    file: BufReader<File>,
    positions: HashMap<String, u64>,
}

impl Sidecar {
    pub fn open(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(FILE);
        let mut file = match File::open(&path) {
            Ok(f) => BufReader::new(f),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
        };
        let mut positions = HashMap::new();
        let mut buffer = String::new();
        let mut offset = 0u64;
        while Self::read_row(&mut file, &mut buffer)? != 0 {
            #[derive(Deserialize)]
            struct Identity<'a> {
                case_id: &'a str,
            }
            let identity: Identity<'_> = serde_json::from_str(&buffer)?;
            ensure!(
                positions.insert(identity.case_id.into(), offset).is_none(),
                "duplicate evidence case"
            );
            offset += buffer.len() as u64;
        }
        Ok(Some(Self { file, positions }))
    }

    fn read_row(file: &mut BufReader<File>, buffer: &mut String) -> Result<usize> {
        buffer.clear();
        let size = file.take((ROW_LIMIT + 2) as u64).read_line(buffer)?;
        ensure!(
            size <= ROW_LIMIT + 1,
            "case evidence row exceeds read limit"
        );
        Ok(size)
    }

    pub fn get(&mut self, id: &str) -> Result<Option<CaseEvidence>> {
        let Some(&offset) = self.positions.get(id) else {
            return Ok(None);
        };
        self.file.seek(SeekFrom::Start(offset))?;
        let mut buffer = String::new();
        Self::read_row(&mut self.file, &mut buffer)?;
        let row: CaseEvidence = serde_json::from_str(&buffer)?;
        ensure!(row.case_id == id, "evidence case digest mismatch");
        row.validate()?;
        Ok(Some(row))
    }
}

pub fn backfill_archived_case(db: &Connection, percent: i64, id: &str) -> Result<()> {
    let recorded = db
        .query_row(
            "SELECT 1 FROM case_evidence WHERE percent=? AND case_id=?",
            params![percent, id],
            |_| Ok(()),
        )
        .optional()?;
    if recorded.is_none() {
        archive(db, percent, id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_context_survives_expiration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut store = crate::storage::Store::open(temp.path())?;
        let db = &mut store.db;
        db.execute("INSERT INTO clean_cases VALUES (20,'family','variant','case','train','session_activity','scope','[]','{}')", [])?;
        db.execute(
            "INSERT INTO events VALUES ('older','other',999,0,'ConPot','tcp','connect',NULL,NULL),
            ('auth','case',1000,0,'Cowrie','ssh','auth_success',NULL,NULL),
            ('next','case',1001,1,'Cowrie','ssh','unclassified',NULL,NULL)",
            [],
        )?;
        archive(db, 20, "case")?;
        crate::storage::expire(db, 2)?;
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM events", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        write_snapshot(db, 20, temp.path())?;
        let mut snapshot = Sidecar::open(temp.path())?.context("missing evidence")?;
        let evidence = snapshot.get("case")?.context("missing case")?;
        assert_eq!(evidence.session_ids().collect::<Vec<_>>(), ["auth", "next"]);
        assert_eq!(evidence.events[0].relation, Relation::Nearby);
        Ok(())
    }
}
