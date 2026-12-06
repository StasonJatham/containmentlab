
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, group_id TEXT NOT NULL, observed INTEGER NOT NULL,
    sequence INTEGER NOT NULL, sensor TEXT NOT NULL, proto TEXT NOT NULL,
    kind TEXT NOT NULL, detail TEXT, status INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS events_time ON events(observed);
CREATE INDEX IF NOT EXISTS events_group_time ON events(group_id, observed, sequence, id);
CREATE TABLE IF NOT EXISTS split_ledger (
    family TEXT NOT NULL, eval_percent INTEGER NOT NULL, label TEXT NOT NULL, split TEXT NOT NULL,
    PRIMARY KEY (eval_percent, family)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS clean_cases (
    percent INTEGER NOT NULL, family TEXT NOT NULL, variant TEXT NOT NULL, id TEXT NOT NULL,
    split TEXT NOT NULL, label TEXT NOT NULL, scope TEXT NOT NULL, shingles TEXT NOT NULL, row_json TEXT NOT NULL,
    PRIMARY KEY (percent,family,variant), UNIQUE(percent,id)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS selection_window (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), lower_ms INTEGER NOT NULL, upper_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS selection_dirty (gid TEXT PRIMARY KEY) WITHOUT ROWID;
DROP TRIGGER IF EXISTS selection_insert;
CREATE TRIGGER IF NOT EXISTS selection_insert_late AFTER INSERT ON events
WHEN EXISTS(SELECT 1 FROM selection_window WHERE NEW.observed<=upper_ms)
  OR EXISTS(SELECT 1 FROM selected_groups WHERE gid=NEW.group_id) BEGIN
    INSERT OR IGNORE INTO selection_dirty VALUES(NEW.group_id);
END;
CREATE TRIGGER IF NOT EXISTS selection_delete AFTER DELETE ON events
WHEN EXISTS(SELECT 1 FROM selection_window) BEGIN
    INSERT OR IGNORE INTO selection_dirty VALUES(OLD.group_id);
END;
CREATE TABLE IF NOT EXISTS shapes (
    id INTEGER PRIMARY KEY, family TEXT NOT NULL, variant TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0,
    UNIQUE(family,variant)
);
CREATE TABLE IF NOT EXISTS selected_groups (
    gid TEXT PRIMARY KEY, observed INTEGER NOT NULL, shape INTEGER NOT NULL
) WITHOUT ROWID;
