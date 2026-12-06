//! Own the SQLite connection and its single-writer lease for an entire cycle.
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension};
use std::fs::{self, DirBuilder, File, OpenOptions};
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

/// Flush a staged output before its rename, including the directory entries.
pub(crate) fn sync_output(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            sync_output(&path)?;
        } else {
            File::open(&path)?.sync_all()?;
        }
    }
    File::open(dir)?.sync_all()?;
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
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        anyhow::ensure!(
            version <= 2,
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
        if version < 2 {
            let tx = db.transaction()?;
            tx.execute_batch(include_str!("evidence_tables.sql"))?;
            tx.pragma_update(None, "user_version", 2)?;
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
            "DELETE FROM events WHERE id IN (
                SELECT e.id FROM events e WHERE e.observed < ?1 AND NOT EXISTS (
                    SELECT 1 FROM events later WHERE later.group_id=e.group_id AND later.observed>=?1
                ) ORDER BY e.observed LIMIT 512
            )",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiration_keeps_earlier_evidence_from_sessions_that_cross_the_cutoff() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        initialize_schema(&db)?;
        db.execute_batch(
            "INSERT INTO events VALUES
             ('a','closed',1000,0,'Cowrie','ssh','connect',NULL,NULL),
             ('b','spanning',1000,0,'Cowrie','ssh','connect',NULL,NULL),
             ('c','spanning',3000,1,'Cowrie','ssh','auth_success',NULL,NULL);",
        )?;
        assert_eq!(expire(&mut db, 2)?, 1);
        let kept: i64 = db.query_row(
            "SELECT count(*) FROM events WHERE group_id='spanning'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(kept, 2);
        Ok(())
    }
}
