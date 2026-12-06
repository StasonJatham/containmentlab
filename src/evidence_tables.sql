CREATE TABLE IF NOT EXISTS event_source (
    id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    precision INTEGER NOT NULL CHECK(precision BETWEEN 0 AND 9),
    session_ref TEXT,
    artifact_sha256 TEXT,
    submillis INTEGER NOT NULL CHECK(submillis BETWEEN 0 AND 999999),
    field_state TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS source_rejections (
    id TEXT PRIMARY KEY, reason TEXT NOT NULL, window_end INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS source_rejections_time ON source_rejections(window_end);
CREATE TABLE IF NOT EXISTS source_windows (
    projection TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL, receipt TEXT NOT NULL,
    PRIMARY KEY (projection,start,end)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS case_evidence (
    percent INTEGER NOT NULL, case_id TEXT NOT NULL, evidence_json TEXT NOT NULL,
    PRIMARY KEY (percent,case_id),
    FOREIGN KEY (percent,case_id) REFERENCES clean_cases(percent,id) ON DELETE CASCADE
) WITHOUT ROWID;
