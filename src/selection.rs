//! Incremental, reconstructible index of session behavior within a time window.
use crate::behavior::{Case, Event, group_case};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::Serializer as _;
use std::collections::{BTreeMap, HashMap};

type Families = BTreeMap<String, Vec<Case>>;
pub struct Selection {
    pub families: Families,
    pub frequency: BTreeMap<String, i64>,
}

fn event(row: &Row<'_>) -> rusqlite::Result<Event> {
    Ok(Event {
        observed: row.get(1)?,
        sensor: row.get(2)?,
        proto: row.get(3)?,
        kind: row.get(4)?,
        detail: row.get(5)?,
        status: row.get(6)?,
    })
}

const COLUMNS: &str = "e.group_id,e.observed,e.sensor,e.proto,e.kind,e.detail,e.status";

#[derive(Default)]
struct ShapeCache {
    fingerprints: HashMap<(String, String), i64>,
    short_patterns: HashMap<Vec<u8>, i64>,
    scratch: Vec<u8>,
}

const MAX_PATTERN_EVENTS: usize = 48;
const MAX_PATTERN_KEYS: usize = 1024;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_CASE_EVENTS: usize = 2048;
const CASE_PREFIX_EVENTS: usize = 1536;

#[derive(Default)]
struct SessionSample {
    events: Vec<Event>,
    tail_cursor: usize,
    truncated: bool,
}

impl SessionSample {
    fn push(&mut self, event: Event) {
        if self.events.len() < MAX_CASE_EVENTS {
            self.events.push(event);
        } else {
            self.truncated = true;
            self.events[CASE_PREFIX_EVENTS + self.tail_cursor] = event;
            self.tail_cursor = (self.tail_cursor + 1) % (MAX_CASE_EVENTS - CASE_PREFIX_EVENTS);
        }
    }

    fn ordered(&mut self) -> &[Event] {
        if self.truncated {
            self.events[CASE_PREFIX_EVENTS..].rotate_left(self.tail_cursor);
            self.tail_cursor = 0;
        }
        &self.events
    }

    fn clear(&mut self) {
        self.events.clear();
        self.tail_cursor = 0;
        self.truncated = false;
    }
}

impl ShapeCache {
    fn prepare_key(&mut self, events: &[Event]) -> Result<bool> {
        self.scratch.clear();
        if events.len() > MAX_PATTERN_EVENTS {
            return Ok(false);
        }
        // Shape classification depends on event order and time ties. The actual
        // timestamps and sensor are retained when building the chosen representative.
        let mut previous = None;
        let tokens = events.iter().map(|event| {
            let time_tie = previous.replace(event.observed) == Some(event.observed);
            (
                &event.proto,
                &event.kind,
                if event.kind == "payload_observed" {
                    None
                } else {
                    event.detail.as_deref()
                },
                event.status,
                time_tie,
            )
        });
        serde_json::Serializer::new(&mut self.scratch).collect_seq(tokens)?;
        Ok(self.scratch.len() <= MAX_PATTERN_BYTES)
    }
}

fn index_group(
    tx: &Transaction<'_>,
    shapes: &mut ShapeCache,
    gid: &str,
    events: &[Event],
    lower: i64,
    upper: i64,
) -> Result<()> {
    let Some(last) = events.last() else {
        return Ok(());
    };
    if !(lower..=upper).contains(&last.observed) {
        return Ok(());
    }
    let cacheable = shapes.prepare_key(events)?;
    let shape = if cacheable && let Some(&known) = shapes.short_patterns.get(&shapes.scratch) {
        known
    } else {
        let case = group_case(gid, events)?;
        let key = (case.family, case.variant);
        let shape = if let Some(id) = shapes.fingerprints.get(&key) {
            *id
        } else {
            tx.prepare_cached("INSERT OR IGNORE INTO shapes(family,variant) VALUES (?,?)")?
                .execute(params![key.0, key.1])?;
            let id: i64 = tx
                .prepare_cached("SELECT id FROM shapes WHERE family=? AND variant=?")?
                .query_row(params![key.0, key.1], |r| r.get(0))?;
            shapes.fingerprints.insert(key, id);
            id
        };
        if cacheable && shapes.short_patterns.len() < MAX_PATTERN_KEYS {
            shapes.short_patterns.insert(shapes.scratch.clone(), shape);
        }
        shape
    };
    tx.prepare_cached("INSERT INTO selected_groups VALUES (?,?,?)")?
        .execute(params![gid, last.observed, shape])?;
    Ok(())
}

pub fn select(
    db: &mut Connection,
    lower: i64,
    upper: i64,
    eval_percent: i64,
    catalog: Option<&std::path::Path>,
) -> Result<Selection> {
    let tx = db.transaction()?;
    let previous: Option<(i64, i64)> = tx
        .query_row("SELECT lower_ms,upper_ms FROM selection_window", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let incremental = previous.filter(|(lo, hi)| lower >= *lo && upper >= *hi);
    let from = if let Some((_, hi)) = incremental {
        tx.execute("DELETE FROM selected_groups WHERE observed < ?", [lower])?;
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS candidate_ids(gid TEXT PRIMARY KEY) WITHOUT ROWID;
                          DELETE FROM candidate_ids;
                          INSERT INTO candidate_ids SELECT gid FROM selection_dirty;",
        )?;
        tx.execute("INSERT OR IGNORE INTO candidate_ids SELECT group_id FROM events WHERE observed>? AND observed<=?",
                   params![hi.max(lower.saturating_sub(1)),upper])?;
        tx.execute(
            "DELETE FROM selected_groups WHERE gid IN (SELECT gid FROM selection_dirty)",
            [],
        )?;
        "FROM candidate_ids d CROSS JOIN events e INDEXED BY events_group_time WHERE e.group_id=d.gid ORDER BY d.gid,e.observed,e.sequence,e.id"
    } else {
        // Batch the secondary-index rebuild and shape counts in this transaction.
        // Incremental updates keep the indexes and use the counting triggers.
        tx.execute_batch(
            "DROP TRIGGER selected_add;
             DROP TRIGGER selected_remove;
             DROP INDEX selected_by_shape;
             DROP INDEX selected_by_time;
             DELETE FROM selected_groups;",
        )?;
        "FROM events e INDEXED BY events_group_time ORDER BY e.group_id,e.observed,e.sequence,e.id"
    };
    {
        let mut stmt = tx.prepare(&format!("SELECT {COLUMNS} {from}"))?;
        let mut cursor = stmt.query([])?;
        let mut gid = String::new();
        let mut events = SessionSample::default();
        let mut shapes = ShapeCache::default();
        while let Some(row) = cursor.next()? {
            let id: &str = row.get_ref(0)?.as_str()?;
            if id != gid {
                index_group(&tx, &mut shapes, &gid, events.ordered(), lower, upper)?;
                events.clear();
                gid.clear();
                gid.push_str(id);
            }
            events.push(event(row)?);
        }
        index_group(&tx, &mut shapes, &gid, events.ordered(), lower, upper)?;
    }
    if incremental.is_none() {
        tx.execute_batch(include_str!("selection_index.sql"))?;
        tx.execute(
            "UPDATE shapes SET n=(SELECT count(*) FROM selected_groups WHERE shape=shapes.id)",
            [],
        )?;
    }
    tx.execute("DELETE FROM shapes WHERE n=0", [])?;
    tx.execute("DELETE FROM selection_dirty", [])?;
    tx.execute(
        "INSERT OR REPLACE INTO selection_window VALUES(1,?,?)",
        params![lower, upper],
    )?;
    tx.commit()?;
    if let Some(path) = catalog {
        let hashes = crate::replay::read_glutton_catalog(path)?;
        db.execute_batch("CREATE TEMP TABLE IF NOT EXISTS present_artifacts(hash TEXT PRIMARY KEY) WITHOUT ROWID;
                          DELETE FROM present_artifacts;")?;
        let tx = db.transaction()?;
        {
            let mut statement = tx.prepare("INSERT INTO present_artifacts VALUES (?)")?;
            for hash in hashes.keys() {
                statement.execute([hash])?;
            }
        }
        tx.commit()?;
    }
    let mut families = Families::new();
    let mut frequency = BTreeMap::new();
    let mut stmt = db.prepare(
        "SELECT s.id,s.family,s.variant,s.n,c.id IS NOT NULL
         FROM shapes s LEFT JOIN clean_cases c
           ON c.percent=? AND c.family=s.family AND c.variant=s.variant
         ORDER BY s.family,s.variant",
    )?;
    let mut first = db.prepare(if catalog.is_some() {
        "SELECT g.gid, EXISTS (
                  SELECT 1 FROM events e JOIN present_artifacts p ON p.hash=e.detail
                  WHERE e.group_id=g.gid AND e.sensor='Glutton' AND e.kind='payload_observed'
             ) AS has_report
             FROM selected_groups g WHERE g.shape=?1 AND NOT EXISTS
               (SELECT 1 FROM clean_cases c WHERE c.percent=?2 AND c.id=g.gid)
             ORDER BY has_report DESC, CASE WHEN has_report THEN g.observed END DESC, g.gid LIMIT 1"
    } else {
        "SELECT g.gid FROM selected_groups g WHERE g.shape=?1 AND NOT EXISTS
               (SELECT 1 FROM clean_cases c WHERE c.percent=?2 AND c.id=g.gid)
             ORDER BY g.gid LIMIT 1"
    })?;
    let mut session = db.prepare(&format!(
        "SELECT {COLUMNS} FROM events e WHERE group_id=? ORDER BY observed,sequence,id"
    ))?;
    let mut rows = stmt.query([eval_percent])?;
    let mut previous_family = String::new();
    let mut rank = 0;
    while let Some(row) = rows.next()? {
        let family = row.get_ref(1)?.as_str()?;
        if family != previous_family {
            previous_family.clear();
            previous_family.push_str(family);
            rank = 0;
        }
        rank += 1;
        *frequency.entry(family.to_owned()).or_default() += row.get::<_, i64>(3)?;
        // Rank every shape, including retained variants, to keep the original three slots.
        if rank > 3 || row.get::<_, bool>(4)? {
            continue;
        }
        let Some(gid) = first
            .query_row(params![row.get::<_, i64>(0)?, eval_percent], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
        else {
            continue;
        };
        let mut events = SessionSample::default();
        for item in session.query_map([&gid], event)? {
            events.push(item?);
        }
        let mut case =
            group_case(&gid, events.ordered()).context("index points to an invalid session")?;
        case.context.truncated = events.truncated;
        ensure!(
            case.family == family && case.variant == row.get::<_, String>(2)?,
            "stale session index"
        );
        families.entry(family.to_owned()).or_default().push(case);
    }
    Ok(Selection {
        families,
        frequency,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::encode;

    #[test]
    fn long_sessions_retain_novel_late_observations_in_a_bounded_sample() -> Result<()> {
        let mut sample = SessionSample::default();
        let total = MAX_CASE_EVENTS + 80;
        for at in 0..total {
            sample.push(Event {
                observed: i64::try_from(at)?,
                sensor: "Cowrie".into(),
                proto: "ssh".into(),
                kind: if at + 1 == total {
                    "unclassified"
                } else {
                    "auth_failed"
                }
                .into(),
                detail: None,
                status: None,
            });
        }
        let ordered = sample.ordered();
        assert_eq!(ordered.len(), MAX_CASE_EVENTS);
        assert_eq!(ordered[0].observed, 0);
        assert_eq!(
            ordered[CASE_PREFIX_EVENTS].observed,
            i64::try_from(CASE_PREFIX_EVENTS + 80)?
        );
        let case = group_case("bound", ordered)?;
        assert!(case.tags.iter().any(|tag| tag == "unclassified"));
        assert!(sample.truncated);
        Ok(())
    }

    fn snapshot(selection: Selection) -> Result<(BTreeMap<String, i64>, Vec<String>)> {
        let mut rows = Vec::new();
        for (family, cases) in selection.families {
            for case in cases {
                rows.push(encode(&case, selection.frequency[&family], "eval")?);
            }
        }
        Ok((selection.frequency, rows))
    }

    #[test]
    fn short_patterns_share_shapes_without_losing_time_ties_or_representative_detail() -> Result<()>
    {
        let mut db = Connection::open_in_memory()?;
        crate::storage::initialize_schema(&db)?;
        for (group, start, end) in [("a", 100, 200), ("b", 120, 170), ("c", 150, 150)] {
            for (position, kind, at) in [(0, "auth_success", start), (1, "command", end)] {
                db.execute(
                    "INSERT INTO events VALUES(?,?,?,?,'Cowrie','ssh',?,NULL,NULL)",
                    params![format!("{group}-{position}"), group, at, position, kind],
                )?;
            }
        }
        let selected = select(&mut db, 0, 1000, 20, None)?;
        let observed: BTreeMap<_, _> = selected
            .families
            .values()
            .flatten()
            .map(|case| {
                (
                    case.id.as_str(),
                    (
                        case.tags.iter().any(|tag| tag == "post_login_activity"),
                        case.context.timeline[1].t_s,
                    ),
                )
            })
            .collect();
        assert_eq!(observed.len(), 2);
        assert_eq!(observed.get("a"), Some(&(true, 0.1)));
        assert_eq!(observed.get("c"), Some(&(false, 0.0)));
        assert_eq!(selected.frequency.values().sum::<i64>(), 3);
        Ok(())
    }

    #[test]
    fn retained_cases_keep_rank_and_allow_unpublished_session_representatives() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        crate::storage::initialize_schema(&db)?;
        let add = |db: &Connection, id: &str, group: &str, at: i64, kind: &str| {
            db.execute(
                "INSERT INTO events VALUES(?,?,?,1,'Cowrie','ssh',?,NULL,NULL)",
                params![id, group, at, kind],
            )
        };
        let retain = |db: &Connection, family: &str, variant: &str, id: &str| {
            db.execute(
                "INSERT INTO clean_cases VALUES(20,?,?,?,'eval','label','ssh','[]','{}')",
                params![family, variant, id],
            )
        };
        add(&db, "one", "a", 100, "connect")?;
        let initial = select(&mut db, 0, 200, 20, None)?;
        let old = initial
            .families
            .values()
            .flatten()
            .next()
            .context("missing initial case")?;
        retain(&db, &old.family, &old.variant, "a")?;
        let repeat = select(&mut db, 0, 200, 20, None)?;
        assert!(repeat.families.is_empty());
        assert_eq!(repeat.frequency, initial.frequency);
        assert!(!select(&mut db, 0, 200, 25, None)?.families.is_empty());

        add(&db, "two", "a", 110, "auth_failed")?;
        add(&db, "three", "b", 100, "connect")?;
        add(&db, "four", "b", 110, "auth_failed")?;
        let changed = select(&mut db, 0, 200, 20, None)?;
        let representatives: Vec<_> = changed
            .families
            .values()
            .flatten()
            .map(|case| case.id.as_str())
            .collect();
        assert_eq!(representatives, ["b"]);
        assert_eq!(changed.frequency.values().sum::<i64>(), 2);

        // Three earlier variants consume all slots even when already published.
        let (family, cases) = changed
            .families
            .first_key_value()
            .context("missing variant")?;
        for i in 0..3 {
            let variant = format!("!{i}");
            db.execute(
                "INSERT INTO shapes(family,variant,n) VALUES (?,?,1)",
                params![family, variant],
            )?;
            retain(&db, family, &variant, &format!("retained-{i}"))?;
        }
        assert!(!cases.is_empty());
        let capped = select(&mut db, 0, 200, 20, None)?;
        assert!(capped.families.is_empty());
        assert_eq!(capped.frequency[family], 5);
        Ok(())
    }

    #[test]
    fn catalog_prefers_a_real_report_within_a_shape() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("catalog.tsv");
        let catalogued = "a".repeat(64);
        std::fs::write(&path, format!("{catalogued}\t42\n"))?;
        let mut db = Connection::open_in_memory()?;
        crate::storage::initialize_schema(&db)?;
        for (id, at, hash) in [
            ("a", 1, "b".repeat(64)),
            ("b", 2, catalogued.clone()),
            ("c", 3, catalogued.clone()),
        ] {
            db.execute(
                "INSERT INTO events VALUES (?1,?1,?2,0,'Glutton','tcp','payload_observed',?3,NULL)",
                params![id, at, hash],
            )?;
        }
        let plain = select(&mut db, 0, 4, 20, None)?;
        assert_eq!(
            plain
                .families
                .values()
                .flatten()
                .next()
                .context("missing representative")?
                .id,
            "a"
        );
        let enriched = select(&mut db, 0, 4, 20, Some(&path))?;
        assert_eq!(
            enriched
                .families
                .values()
                .flatten()
                .next()
                .context("missing representative")?
                .id,
            "c"
        );
        assert_eq!(plain.frequency, enriched.frequency);
        Ok(())
    }

    #[test]
    fn delta_matches_full_after_late_events_expiration_and_retries() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        crate::storage::initialize_schema(&db)?;
        let add = |db: &Connection, id: &str, group: &str, at: i64, kind: &str| {
            db.execute(
                "INSERT OR IGNORE INTO events VALUES(?,?,?,1,'Cowrie','ssh',?,NULL,NULL)",
                params![id, group, at, kind],
            )
        };
        add(&db, "a", "matures", 100, "connect")?;
        add(&db, "b", "matures", 210, "auth_failed")?;
        add(&db, "c", "expires", 80, "connect")?;
        add(&db, "d", "changes", 110, "auth_success")?;
        select(&mut db, 0, 150, 20, None)?;
        add(&db, "d", "changes", 110, "auth_success")?;
        add(&db, "e", "changes", 140, "session_closed")?;
        add(&db, "f", "late", 130, "auth_attempt")?;
        add(&db, "g", "future", 400, "connect")?;
        for (low, high) in [(90, 220), (100, 410), (130, 450)] {
            let actual = snapshot(select(&mut db, low, high, 20, None)?)?;
            db.execute("DELETE FROM selection_window", [])?;
            let rebuilt = snapshot(select(&mut db, low, high, 20, None)?)?;
            assert_eq!(actual, rebuilt);
            db.execute("DELETE FROM events WHERE observed < ?", [low])?;
        }
        Ok(())
    }
}
