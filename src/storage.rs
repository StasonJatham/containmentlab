//! Own the SQLite connection and its single-writer lease for an entire cycle.
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension};
use std::fs::{DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

pub fn setting(db: &Connection, key: &str) -> Result<Option<String>> {
    Ok(db
        .query_row("SELECT value FROM settings WHERE key=?", [key], |r| {
            r.get(0)
        })
        .optional()?)
}
pub fn number(db: &Connection, key: &str) -> Result<Option<i64>> {
    setting(db, key)?
        .map(|s| s.parse().with_context(|| format!("invalid {key} in cache")))
        .transpose()
}

pub(crate) fn initialize_schema(db: &Connection) -> Result<()> {
    db.execute_batch(concat!(
        include_str!("schema.sql"),
        include_str!("selection_index.sql")
    ))?;
    Ok(())
}

pub struct Store {
    pub db: Connection,
    _lease: File,
}
impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("open state directory {}", path.display()))?;
        let lock = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path.join("writer.lock"))?;
        lock.try_lock()
            .with_context(|| format!("cannot acquire writer lock for {}", path.display()))?;
        let db_path = path.join("events.sqlite3");
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&db_path)?;
        let mut db = Connection::open(db_path)?;
        db.busy_timeout(Duration::from_secs(15))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        anyhow::ensure!(
            version <= 1,
            "cache schema {version} requires a newer release"
        );
        if version == 0 {
            let tx = db.transaction()?;
            initialize_schema(&tx)?;
            if setting(&tx, "tanner_grouping")?.as_deref() != Some("single_event") {
                tx.execute(
                    "UPDATE events SET group_id=id WHERE sensor='Tanner' AND group_id!=id",
                    [],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO settings VALUES ('tanner_grouping','single_event')",
                    [],
                )?;
            }
            tx.pragma_update(None, "user_version", 1)?;
            tx.commit()?;
        }
        Ok(Self { db, _lease: lock })
    }
}

/// Bound journal growth while deleting. Event triggers mark affected sessions in each commit.
pub fn expire(db: &mut Connection, floor: i64) -> Result<usize> {
    let cutoff = floor
        .checked_mul(1000)
        .context("invalid retention boundary")?;
    let mut expired = 0;
    loop {
        let deleted = db.execute(
            "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE observed < ? ORDER BY observed LIMIT 512)",
            [cutoff],
        )?;
        expired += deleted;
        if deleted < 512 {
            break;
        }
    }
    let tx = db.transaction()?;
    tx.execute("DELETE FROM selected_groups WHERE observed < ?", [cutoff])?;
    tx.execute("DELETE FROM selection_dirty WHERE NOT EXISTS(SELECT 1 FROM events WHERE events.group_id=selection_dirty.gid)",[])?;
    tx.execute("DELETE FROM shapes WHERE n=0", [])?;
    tx.commit()?;
    let free: i64 = db.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
    let pages: i64 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
    if free * 4 >= pages {
        match db.execute_batch("VACUUM") {
            Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {
                eprintln!(
                    "WARN  Cache compaction deferred due to disk space; freed pages are reusable"
                );
            }
            result => result.context("compact local event cache")?,
        }
    }
    Ok(expired)
}
