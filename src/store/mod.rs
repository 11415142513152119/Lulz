//! SQLite persistence: schema migrations, operation history, findings,
//! scope decisions, lab sessions and evidence custody records.
//!
//! One connection guarded by a mutex is enough for this application: writes are
//! short, the engine is the only writer, and WAL keeps the UI responsive while a
//! module finishes in the background.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use rusqlite::{params, Connection};

use crate::core::scheduler::ScheduledRun;
use crate::core::{Error, Params, Result};
use crate::modules::Finding;

/// Bumped whenever the schema changes; each entry migrates one version.
const SCHEMA: &[&str] = &[
    // v1 - everything the workstation persists in the first release.
    r#"
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    platform    TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    notes       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE targets (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    value       TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'host',
    created_at  TEXT NOT NULL,
    UNIQUE(session_id, value)
);

CREATE TABLE objectives (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE operations (
    id           TEXT PRIMARY KEY,
    session_id   TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    module_id    TEXT NOT NULL,
    module_name  TEXT NOT NULL,
    args         TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT,
    progress_done  INTEGER,
    progress_total INTEGER,
    error        TEXT,
    data_json    TEXT NOT NULL DEFAULT 'null'
);
CREATE INDEX operations_session ON operations(session_id, submitted_at);

CREATE TABLE findings (
    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    ordinal      INTEGER NOT NULL,
    severity     TEXT NOT NULL,
    title        TEXT NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    data_json    TEXT,
    PRIMARY KEY(operation_id, ordinal)
);

CREATE TABLE scope_decisions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    at        TEXT NOT NULL,
    target    TEXT NOT NULL,
    allowed   INTEGER NOT NULL,
    reason    TEXT NOT NULL,
    rule      TEXT,
    addresses TEXT NOT NULL DEFAULT ''
);

CREATE TABLE evidence (
    id           TEXT PRIMARY KEY,
    session_id   TEXT REFERENCES sessions(id) ON DELETE SET NULL,
    operation_id TEXT REFERENCES operations(id) ON DELETE SET NULL,
    path         TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    size         INTEGER NOT NULL,
    media_type   TEXT NOT NULL DEFAULT 'application/octet-stream',
    source       TEXT NOT NULL DEFAULT '',
    note         TEXT NOT NULL DEFAULT '',
    captured_at  TEXT NOT NULL
);

CREATE TABLE reports (
    id         TEXT PRIMARY KEY,
    session_id TEXT REFERENCES sessions(id) ON DELETE SET NULL,
    format     TEXT NOT NULL,
    path       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE notes (
    id         TEXT PRIMARY KEY,
    session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"#,
    // v2 - named job presets scoped to a module.
    r#"
CREATE TABLE presets (
id TEXT PRIMARY KEY,
name TEXT NOT NULL,
module_id TEXT NOT NULL,
params_json TEXT NOT NULL DEFAULT '{}',
created_at TEXT NOT NULL,
UNIQUE(module_id, name)
);
CREATE INDEX presets_module ON presets(module_id, created_at DESC);
"#,
    // v3 - durable recurring schedules. Nothing fires on its own at boot; a
    // restored schedule only runs when the scheduler is polled by the app.
    r#"
CREATE TABLE schedules (
id INTEGER PRIMARY KEY,
module_id TEXT NOT NULL,
module_name TEXT NOT NULL,
params_json TEXT NOT NULL DEFAULT '{}',
interval_ms INTEGER NOT NULL,
next_run_at TEXT NOT NULL,
runs INTEGER NOT NULL DEFAULT 0,
max_runs INTEGER NOT NULL DEFAULT 0,
enabled INTEGER NOT NULL DEFAULT 1
);
"#,
];

pub const LATEST_VERSION: i64 = SCHEMA.len() as i64;

#[derive(Clone, Debug)]
pub struct OperationRow {
    pub id: String,
    pub session_id: String,
    pub module_id: String,
    pub module_name: String,
    pub args: String,
    pub status: String,
    pub submitted_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub progress_done: Option<u32>,
    pub progress_total: Option<u32>,
    pub error: Option<String>,
    pub data_json: String,
}

#[derive(Clone, Debug)]
pub struct EvidenceRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub operation_id: Option<String>,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub media_type: String,
    pub source: String,
    pub note: String,
    pub captured_at: String,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StoreStats {
    pub sessions: usize,
    pub operations: usize,
    pub findings: usize,
    pub evidence: usize,
    pub decisions: usize,
    pub reports: usize,
}

#[derive(Clone, Debug)]
pub struct SessionRow {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub created_at: String,
    pub targets: usize,
    pub objectives: usize,
    pub operations: usize,
}

#[derive(Clone, Debug)]
pub struct TargetRow {
    pub id: String,
    pub value: String,
    pub kind: String,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct ObjectiveRow {
    pub id: String,
    pub title: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug)]
pub struct PresetRow {
    pub id: String,
    pub name: String,
    pub params: Params,
    pub created_at: String,
}

pub struct Store {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Store {
    /// Opens (or creates) the database and applies pending migrations.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                Error::other(format!("could not create {}: {err}", parent.display()))
            })?;
        }
        let mut conn = Connection::open(path)
            .map_err(|err| Error::other(format!("could not open {}: {err}", path.display())))?;
        conn.busy_timeout(Duration::from_millis(5_000))
            .map_err(db)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(db)?;
        conn.pragma_update(None, "foreign_keys", "ON").map_err(db)?;
        migrate(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn schema_version(&self) -> Result<i64> {
        let conn = self.lock();
        conn.pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(db)
    }

    /// Updates the platform label of an existing session. This is metadata only;
    /// it never changes the scope rules or authorizes a target.
    pub fn set_session_platform(&self, session: &str, platform: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE sessions SET platform = ?2 WHERE id = ?1",
            params![session, platform],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn ensure_session(&self, id: &str, name: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO sessions (id, name, platform, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO NOTHING",
            params![id, name, std::env::consts::OS, now()],
        )
        .map_err(db)?;
        Ok(())
    }

    /// Deletes whole sessions beyond the retention window. Operations,
    /// findings, targets and objectives cascade with their session; evidence
    /// and report rows survive with a null session so custody is not erased.
    pub fn prune_sessions(&self, keep: u32) -> Result<usize> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM sessions WHERE id NOT IN (
                 SELECT id FROM sessions ORDER BY created_at DESC, id DESC LIMIT ?1
             )",
            params![keep],
        )
        .map_err(db)
    }

    /// Every saved schedule, oldest id first. Values are the operator's exact
    /// parameters minus credential-like keys, matching saved presets.
    pub fn schedules(&self) -> Result<Vec<ScheduledRun>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, module_id, module_name, params_json, interval_ms,
next_run_at, runs, max_runs, enabled FROM schedules ORDER BY id",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map([], |row| {
                let interval_ms: u64 = row.get::<_, i64>(4)?.max(10_000) as u64;
                let next_run: String = row.get(5)?;
                Ok(ScheduledRun {
                    id: row.get::<_, i64>(0)?.max(1) as u64,
                    module_id: row.get(1)?,
                    module_name: row.get(2)?,
                    params: Params::from_json(&row.get::<_, String>(3)?),
                    interval: Duration::from_millis(interval_ms),
                    next_run: parse_time(&next_run).unwrap_or(SystemTime::UNIX_EPOCH),
                    runs: row.get::<_, i64>(6)?.max(0) as u32,
                    max_runs: row.get::<_, i64>(7)?.max(0) as u32,
                    enabled: row.get::<_, i64>(8)? != 0,
                })
            })
            .map_err(db)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(db)
    }

    pub fn save_schedule(&self, run: &ScheduledRun) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO schedules
(id, module_id, module_name, params_json, interval_ms, next_run_at,
runs, max_runs, enabled)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
ON CONFLICT(id) DO UPDATE SET
module_id = excluded.module_id,
module_name = excluded.module_name,
params_json = excluded.params_json,
interval_ms = excluded.interval_ms,
next_run_at = excluded.next_run_at,
runs = excluded.runs,
max_runs = excluded.max_runs,
enabled = excluded.enabled",
            params![
                run.id as i64,
                run.module_id,
                run.module_name,
                run.params.redacted().to_json(),
                run.interval.as_millis().min(i64::MAX as u128) as i64,
                time_string(run.next_run),
                run.runs as i64,
                run.max_runs as i64,
                if run.enabled { 1i64 } else { 0i64 },
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn delete_schedule(&self, id: u64) -> Result<()> {
        let conn = self.lock();
        conn.execute("DELETE FROM schedules WHERE id = ?1", params![id as i64])
            .map_err(db)?;
        Ok(())
    }

    pub fn insert_operation(&self, row: &OperationRow) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO operations
             (id, session_id, module_id, module_name, args, status, submitted_at,
              started_at, finished_at, progress_done, progress_total, error, data_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                row.id,
                row.session_id,
                row.module_id,
                row.module_name,
                row.args,
                row.status,
                row.submitted_at,
                row.started_at,
                row.finished_at,
                row.progress_done,
                row.progress_total,
                row.error,
                row.data_json,
            ],
        )
        .map_err(db)?;
        // Keep each session's persisted history bounded. Active rows are
        // never candidates; findings cascade with their operation.
        conn.execute(
            "DELETE FROM operations
             WHERE session_id = ?1
               AND status IN ('Done', 'Failed', 'Cancelled')
               AND id NOT IN (
                   SELECT id FROM operations WHERE session_id = ?1
                   ORDER BY submitted_at DESC LIMIT 2000
               )",
            params![row.session_id],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn update_operation(&self, row: &OperationRow) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE operations SET status = ?2, started_at = ?3, finished_at = ?4,
             progress_done = ?5, progress_total = ?6, error = ?7, data_json = ?8
             WHERE id = ?1",
            params![
                row.id,
                row.status,
                row.started_at,
                row.finished_at,
                row.progress_done,
                row.progress_total,
                row.error,
                row.data_json,
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    /// Replaces all findings for one operation inside a single transaction.
    pub fn replace_findings(&self, operation_id: &str, findings: &[Finding]) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        tx.execute(
            "DELETE FROM findings WHERE operation_id = ?1",
            params![operation_id],
        )
        .map_err(db)?;
        for (ordinal, finding) in findings.iter().enumerate() {
            tx.execute(
                "INSERT INTO findings (operation_id, ordinal, severity, title, detail, data_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    operation_id,
                    ordinal as i64,
                    finding.severity.label(),
                    finding.label,
                    finding.value,
                    None::<String>,
                ],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(())
    }

    pub fn insert_decision(
        &self,
        at: &str,
        target: &str,
        allowed: bool,
        reason: &str,
        rule: Option<&str>,
        addresses: &str,
    ) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO scope_decisions (at, target, allowed, reason, rule, addresses)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![at, target, allowed as i64, reason, rule, addresses],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn insert_evidence(&self, record: &EvidenceRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO evidence
             (id, session_id, operation_id, path, sha256, size, media_type, source, note, captured_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                record.id,
                record.session_id,
                record.operation_id,
                record.path,
                record.sha256,
                record.size as i64,
                record.media_type,
                record.source,
                record.note,
                record.captured_at,
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn list_evidence(&self, limit: usize) -> Result<Vec<EvidenceRecord>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, session_id, operation_id, path, sha256, size, media_type,
                        source, note, captured_at
                 FROM evidence ORDER BY captured_at DESC LIMIT ?1",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                Ok(EvidenceRecord {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    operation_id: row.get(2)?,
                    path: row.get(3)?,
                    sha256: row.get(4)?,
                    size: row.get::<_, i64>(5)? as u64,
                    media_type: row.get(6)?,
                    source: row.get(7)?,
                    note: row.get(8)?,
                    captured_at: row.get(9)?,
                })
            })
            .map_err(db)?;
        let mut records = Vec::new();
        for record in rows {
            records.push(record.map_err(db)?);
        }
        Ok(records)
    }

    pub fn record_report(&self, id: &str, session: &str, format: &str, path: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO reports (id, session_id, format, path, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, session, format, path, now()],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn recent_operations(&self, limit: usize) -> Result<Vec<OperationRow>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, session_id, module_id, module_name, args, status,
                        submitted_at, started_at, finished_at, progress_done,
                        progress_total, error, data_json
                 FROM operations ORDER BY submitted_at DESC LIMIT ?1",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                Ok(OperationRow {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    module_id: row.get(2)?,
                    module_name: row.get(3)?,
                    args: row.get(4)?,
                    status: row.get(5)?,
                    submitted_at: row.get(6)?,
                    started_at: row.get(7)?,
                    finished_at: row.get(8)?,
                    progress_done: row.get(9)?,
                    progress_total: row.get(10)?,
                    error: row.get(11)?,
                    data_json: row.get(12)?,
                })
            })
            .map_err(db)?;
        let mut operations = Vec::new();
        for row in rows {
            operations.push(row.map_err(db)?);
        }
        Ok(operations)
    }

    pub fn operations_for_session(&self, session: &str, limit: usize) -> Result<Vec<OperationRow>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, session_id, module_id, module_name, args, status,
submitted_at, started_at, finished_at, progress_done,
progress_total, error, data_json
FROM operations WHERE session_id = ?1
ORDER BY submitted_at DESC LIMIT ?2",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![session, limit as i64], |row| {
                Ok(OperationRow {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    module_id: row.get(2)?,
                    module_name: row.get(3)?,
                    args: row.get(4)?,
                    status: row.get(5)?,
                    submitted_at: row.get(6)?,
                    started_at: row.get(7)?,
                    finished_at: row.get(8)?,
                    progress_done: row.get(9)?,
                    progress_total: row.get(10)?,
                    error: row.get(11)?,
                    data_json: row.get(12)?,
                })
            })
            .map_err(db)?;
        let mut operations = Vec::new();
        for row in rows {
            operations.push(row.map_err(db)?);
        }
        Ok(operations)
    }

    /// Findings for one operation, in their recorded order.
    pub fn findings(&self, operation_id: &str) -> Result<Vec<Finding>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT severity, title, detail FROM findings
                 WHERE operation_id = ?1 ORDER BY ordinal ASC",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![operation_id], |row| {
                let severity: String = row.get(0)?;
                Ok(Finding::new(
                    match severity.as_str() {
                        "HIGH" => crate::modules::Severity::High,
                        "WARN" => crate::modules::Severity::Warn,
                        "PASS" => crate::modules::Severity::Ok,
                        _ => crate::modules::Severity::Info,
                    },
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(db)?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row.map_err(db)?);
        }
        Ok(findings)
    }

    pub fn sessions(&self, limit: usize) -> Result<Vec<SessionRow>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT s.id, s.name, s.platform, s.created_at,
                    (SELECT COUNT(*) FROM targets t WHERE t.session_id = s.id),
                    (SELECT COUNT(*) FROM objectives o WHERE o.session_id = s.id),
                    (SELECT COUNT(*) FROM operations p WHERE p.session_id = s.id)
                 FROM sessions s ORDER BY s.created_at DESC LIMIT ?1",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                Ok(SessionRow {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    platform: row.get(2)?,
                    created_at: row.get(3)?,
                    targets: row.get::<_, i64>(4)? as usize,
                    objectives: row.get::<_, i64>(5)? as usize,
                    operations: row.get::<_, i64>(6)? as usize,
                })
            })
            .map_err(db)?;
        let mut sessions = Vec::new();
        for row in rows {
            sessions.push(row.map_err(db)?);
        }
        Ok(sessions)
    }

    /// Adds a planned target to a lab session. Returns false when it already
    /// exists. This records intent only; a target still has to pass the scope
    /// service before any module may contact it.
    pub fn add_target(&self, session: &str, value: &str, kind: &str) -> Result<bool> {
        let conn = self.lock();
        let changed = conn
            .execute(
                "INSERT INTO targets (id, session_id, value, kind, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(session_id, value) DO NOTHING",
                params![
                    uuid::Uuid::now_v7().to_string(),
                    session,
                    value,
                    kind,
                    now()
                ],
            )
            .map_err(db)?;
        Ok(changed > 0)
    }

    /// Saves a named preset for one module. A preset name is unique per module:
    /// saving the same name again replaces its parameters instead of duplicating it.
    /// Each module keeps at most 25 presets, oldest pruned first.
    pub fn save_preset(&self, name: &str, module_id: &str, params: &Params) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::bad("preset name", "a name is required"));
        }
        let conn = self.lock();
        conn.execute(
            "INSERT INTO presets (id, name, module_id, params_json, created_at)
VALUES (?1, ?2, ?3, ?4, ?5)
ON CONFLICT(module_id, name) DO UPDATE SET
params_json = excluded.params_json,
created_at = excluded.created_at",
            params![
                uuid::Uuid::now_v7().to_string(),
                name,
                module_id,
                params.redacted().to_json(),
                now()
            ],
        )
        .map_err(db)?;
        conn.execute(
            "DELETE FROM presets WHERE module_id = ?1 AND id NOT IN (
SELECT id FROM presets WHERE module_id = ?1
ORDER BY created_at DESC, rowid DESC LIMIT 25
)",
            params![module_id],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn presets(&self, module_id: &str) -> Result<Vec<PresetRow>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, name, module_id, params_json, created_at
FROM presets WHERE module_id = ?1
ORDER BY created_at DESC, rowid DESC LIMIT 25",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![module_id], |row| {
                let raw: String = row.get(3)?;
                Ok(PresetRow {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    params: Params::from_json(&raw),
                    created_at: row.get(4)?,
                })
            })
            .map_err(db)?;
        let mut presets = Vec::new();
        for row in rows {
            presets.push(row.map_err(db)?);
        }
        Ok(presets)
    }

    pub fn delete_preset(&self, id: &str) -> Result<bool> {
        let conn = self.lock();
        let changed = conn
            .execute("DELETE FROM presets WHERE id = ?1", params![id])
            .map_err(db)?;
        Ok(changed > 0)
    }

    pub fn targets(&self, session: &str) -> Result<Vec<TargetRow>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, value, kind, created_at FROM targets
                 WHERE session_id = ?1 ORDER BY created_at ASC",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![session], |row| {
                Ok(TargetRow {
                    id: row.get(0)?,
                    value: row.get(1)?,
                    kind: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .map_err(db)?;
        let mut targets = Vec::new();
        for row in rows {
            targets.push(row.map_err(db)?);
        }
        Ok(targets)
    }

    pub fn remove_target(&self, id: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute("DELETE FROM targets WHERE id = ?1", params![id])
            .map_err(db)?;
        Ok(())
    }

    pub fn add_objective(&self, session: &str, title: &str) -> Result<()> {
        let conn = self.lock();
        let stamp = now();
        conn.execute(
            "INSERT INTO objectives (id, session_id, title, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'open', ?4, ?4)",
            params![uuid::Uuid::now_v7().to_string(), session, title, stamp],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn objectives(&self, session: &str) -> Result<Vec<ObjectiveRow>> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, title, status, created_at, updated_at FROM objectives
                 WHERE session_id = ?1 ORDER BY created_at ASC",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![session], |row| {
                Ok(ObjectiveRow {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    status: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })
            .map_err(db)?;
        let mut objectives = Vec::new();
        for row in rows {
            objectives.push(row.map_err(db)?);
        }
        Ok(objectives)
    }

    pub fn set_objective_status(&self, id: &str, status: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE objectives SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status, now()],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn stats(&self) -> Result<StoreStats> {
        let conn = self.lock();
        let count = |table: &str| -> Result<usize> {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            conn.query_row(&sql, [], |row| row.get::<_, i64>(0))
                .map(|value| value as usize)
                .map_err(db)
        };
        Ok(StoreStats {
            sessions: count("sessions")?,
            operations: count("operations")?,
            findings: count("findings")?,
            evidence: count("evidence")?,
            decisions: count("scope_decisions")?,
            reports: count("reports")?,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|err| err.into_inner())
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(db)?;
    if version > LATEST_VERSION {
        return Err(Error::other(format!(
            "database schema v{version} is newer than this build (v{LATEST_VERSION}); refusing to downgrade"
        )));
    }
    for (index, statement) in SCHEMA.iter().enumerate() {
        let target = index as i64 + 1;
        if version < target {
            let tx = conn.transaction().map_err(db)?;
            tx.execute_batch(statement).map_err(db)?;
            tx.pragma_update(None, "user_version", target).map_err(db)?;
            tx.commit().map_err(db)?;
        }
    }
    Ok(())
}

fn db(err: rusqlite::Error) -> Error {
    Error::other(format!("store: {err}"))
}

pub fn now() -> String {
    chrono::Local::now().to_rfc3339()
}

pub fn time_string(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(time).to_rfc3339()
}

pub fn parse_time(text: &str) -> Option<SystemTime> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(SystemTime::from)
}

#[cfg(test)]
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lulz-store-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::Severity;

    fn sample_operation(id: &str, session: &str) -> OperationRow {
        OperationRow {
            id: id.to_string(),
            session_id: session.to_string(),
            module_id: "system.info".to_string(),
            module_name: "System info".to_string(),
            args: "target=127.0.0.1".to_string(),
            status: "Done".to_string(),
            submitted_at: now(),
            started_at: Some(now()),
            finished_at: Some(now()),
            progress_done: None,
            progress_total: None,
            error: None,
            data_json: "null".to_string(),
        }
    }

    #[test]
    fn migrates_persists_and_reads_back() {
        let dir = scratch("migrate");
        let path = dir.join("lulz.db");
        let store = Store::open(&path).expect("open");
        assert_eq!(store.schema_version().expect("version"), LATEST_VERSION);
        store.ensure_session("s1", "test session").expect("session");
        store
            .insert_operation(&sample_operation("op1", "s1"))
            .expect("operation");
        let finding = Finding {
            severity: Severity::High,
            label: "exposed service".to_string(),
            value: "detail".to_string(),
        };
        store.replace_findings("op1", &[finding]).expect("findings");
        store
            .insert_decision("now", "127.0.0.1", true, "loopback", None, "127.0.0.1")
            .expect("decision");
        store
            .insert_evidence(&EvidenceRecord {
                id: "e1".to_string(),
                session_id: Some("s1".to_string()),
                operation_id: Some("op1".to_string()),
                path: "evidence/e1.json".to_string(),
                sha256: "abc".to_string(),
                size: 3,
                media_type: "application/json".to_string(),
                source: "test".to_string(),
                note: String::new(),
                captured_at: now(),
            })
            .expect("evidence");
        let stats = store.stats().expect("stats");
        assert_eq!(stats.operations, 1);
        assert_eq!(stats.findings, 1);
        assert_eq!(stats.evidence, 1);
        assert_eq!(stats.decisions, 1);
        let rows = store.recent_operations(10).expect("rows");
        let session_rows = store
            .operations_for_session("s1", 10)
            .expect("session rows");
        assert_eq!(session_rows.len(), 1);
        assert_eq!(session_rows[0].id, "op1");
        assert!(store
            .operations_for_session("missing", 10)
            .expect("missing session")
            .is_empty());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].module_id, "system.info");
        assert_eq!(store.list_evidence(10).expect("evidence rows").len(), 1);
        assert!(parse_time(&rows[0].submitted_at).is_some());
        drop(store);
        let reopened = Store::open(&path).expect("reopen");
        assert_eq!(reopened.stats().expect("stats").operations, 1);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn presets_upsert_and_delete() {
        let dir = scratch("presets");
        let store = Store::open(&dir.join("lulz.db")).expect("open");
        let first = Params::new()
            .with("target", "10.0.0.1")
            .with("secret", "hunter2");
        store
            .save_preset("lab dns", "network.dns", &first)
            .expect("save preset");
        let rows = store.presets("network.dns").expect("presets");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "lab dns");
        assert_eq!(rows[0].params.get("target"), Some("10.0.0.1"));
        assert!(rows[0].params.get("secret").is_none());

        let second = Params::new().with("target", "10.0.0.2");
        store
            .save_preset("lab dns", "network.dns", &second)
            .expect("replace preset");
        let rows = store.presets("network.dns").expect("presets");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].params.get("target"), Some("10.0.0.2"));

        store
            .save_preset("alternate", "network.dns", &first)
            .expect("second preset");
        assert_eq!(store.presets("network.dns").expect("presets").len(), 2);
        let id = store.presets("network.dns").expect("presets")[0].id.clone();
        assert!(store.delete_preset(&id).expect("delete"));
        assert_eq!(store.presets("network.dns").expect("presets").len(), 1);
        assert!(!store.delete_preset(&id).expect("missing delete"));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedules_persist_and_redact_credentials() {
        let dir = scratch("schedules");
        let path = dir.join("lulz.db");
        let next = SystemTime::UNIX_EPOCH + Duration::from_secs(9_000);
        {
            let store = Store::open(&path).expect("open");
            store
                .save_schedule(&ScheduledRun {
                    id: 3,
                    module_id: "network.dns".to_string(),
                    module_name: "DNS diagnostics".to_string(),
                    params: Params::new()
                        .with("name", "example.com")
                        .with("api_key", "never-store-this"),
                    interval: Duration::from_secs(300),
                    next_run: next,
                    runs: 4,
                    max_runs: 12,
                    enabled: true,
                })
                .expect("save schedule");
        }
        let store = Store::open(&path).expect("reopen");
        let rows = store.schedules().expect("schedules");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 3);
        assert_eq!(rows[0].module_id, "network.dns");
        assert_eq!(rows[0].params.get("name"), Some("example.com"));
        assert!(rows[0].params.get("api_key").is_none());
        assert_eq!(rows[0].runs, 4);
        assert_eq!(rows[0].max_runs, 12);
        assert!(rows[0].enabled);
        assert_eq!(parse_time(&time_string(next)), Some(next));
        store.delete_schedule(3).expect("delete");
        assert!(store.schedules().expect("empty").is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_database_gains_presets_table() {
        let dir = scratch("v1-to-v2");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("lulz.db");
        {
            let conn = Connection::open(&path).expect("v1 open");
            conn.execute_batch(SCHEMA[0]).expect("v1 schema");
            conn.pragma_update(None, "user_version", 1)
                .expect("v1 version");
        }
        let store = Store::open(&path).expect("upgrade");
        assert_eq!(store.schema_version().expect("version"), LATEST_VERSION);
        store
            .save_preset(
                "upgraded",
                "network.dns",
                &Params::new().with("target", "10.0.0.3"),
            )
            .expect("preset after upgrade");
        assert_eq!(store.presets("network.dns").expect("presets").len(), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_removes_old_sessions_and_their_operations() {
        let dir = scratch("retention");
        let store = Store::open(&dir.join("lulz.db")).expect("open");
        for index in 0..3 {
            let session = format!("s{index}");
            store
                .ensure_session(&session, "retention test")
                .expect("session");
            store
                .insert_operation(&sample_operation(&format!("op{index}"), &session))
                .expect("operation");
        }
        assert_eq!(store.prune_sessions(2).expect("prune"), 1);
        assert_eq!(store.sessions(10).expect("sessions").len(), 2);
        assert_eq!(store.stats().expect("stats").operations, 2);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_a_newer_schema() {
        let dir = scratch("newer");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("lulz.db");
        {
            let conn = Connection::open(&path).expect("open raw");
            conn.pragma_update(None, "user_version", 99).expect("set");
        }
        match Store::open(&path) {
            Ok(_) => panic!("a newer schema must be refused"),
            Err(error) => assert!(error.brief().contains("newer")),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
