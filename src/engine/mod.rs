//! Central execution engine: module registration, asynchronous job execution,
//! concurrency limiting, cancellation, progress reporting and structured logging.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::SystemTime;

use tokio::runtime::Runtime;
use tokio::sync::Semaphore;

use crate::core::config::AppConfig;
use crate::core::logbus::{Level, LogBus};
use crate::core::scope::{Authorization, Decision, ScopeService};
use crate::core::{Error, Params, Result};
use crate::modules::{Finding, Module};
use crate::store::{OperationRow, Store};

pub type JobId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn label(self) -> &'static str {
        match self {
            JobStatus::Queued => "QUEUED",
            JobStatus::Running => "RUNNING",
            JobStatus::Done => "DONE",
            JobStatus::Failed => "FAILED",
            JobStatus::Cancelled => "CANCELLED",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            JobStatus::Done | JobStatus::Failed | JobStatus::Cancelled
        )
    }
}

/// Cooperative cancellation flag shared between the engine and a running module.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Debug)]
pub struct Job {
    /// Stable operation id used for persistence (UUIDv7).
    pub uid: String,
    /// Lab session this operation belongs to.
    pub session: String,
    /// Monotonic per-process id used by the UI.
    pub id: JobId,
    pub module_id: String,
    pub module_name: String,
    pub args: String,
    /// Exact raw parameters of this run, used by repeat without reparsing the summary.
    pub params: Params,
    pub status: JobStatus,
    pub submitted: SystemTime,
    pub started: Option<SystemTime>,
    pub finished: Option<SystemTime>,
    pub progress: Option<(u32, u32)>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub data: serde_json::Value,
    pub cancel: CancelToken,
    pub log_count: usize,
}

impl Job {
    pub fn duration_secs(&self) -> Option<f64> {
        let started = self.started?;
        let finished = self.finished.unwrap_or_else(SystemTime::now);
        finished
            .duration_since(started)
            .ok()
            .map(|d| d.as_secs_f64())
    }

    pub fn progress_fraction(&self) -> Option<f32> {
        self.progress.and_then(|(done, total)| {
            if total == 0 {
                None
            } else {
                Some((done as f32 / total as f32).clamp(0.0, 1.0))
            }
        })
    }
}

struct Inner {
    jobs: Vec<Job>,
    next_id: JobId,
    revision: u64,
    max_jobs: usize,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            jobs: Vec::new(),
            next_id: 0,
            revision: 0,
            max_jobs: 250,
        }
    }
}

impl Inner {
    /// Drops the oldest finished operations once the history budget is
    /// exceeded. Active operations are never evicted.
    fn prune(&mut self) {
        while self.jobs.len() > self.max_jobs {
            let Some(index) = self.jobs.iter().position(|job| job.status.is_terminal()) else {
                break;
            };
            self.jobs.remove(index);
        }
    }
}

/// Shared state for the whole application. Cloned via `Arc` into the UI.
pub struct Engine {
    modules: Vec<Arc<dyn Module>>,
    inner: Mutex<Inner>,
    logs: Arc<LogBus>,
    runtime: Arc<Runtime>,
    semaphore: Mutex<Arc<Semaphore>>,
    config: Mutex<AppConfig>,
    scope: Mutex<ScopeService>,
    store: Mutex<Option<Arc<Store>>>,
    session: String,
    /// Cached deep copy of the job list, invalidated by the revision counter.
    snapshot: Mutex<Option<(u64, Arc<Vec<Job>>)>>,
    repaint: Arc<dyn Fn() + Send + Sync>,
}

impl Engine {
    #[cfg(test)]
    pub fn new(
        modules: Vec<Arc<dyn Module>>,
        logs: Arc<LogBus>,
        config: AppConfig,
        runtime: Arc<Runtime>,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Arc<Self> {
        Self::with_store(modules, logs, config, runtime, repaint, None)
    }

    /// Builds an engine backed by a persistent store. Completed operations
    /// from earlier runs are restored into the history (without findings,
    /// which are read on demand from the database).
    pub fn with_store(
        modules: Vec<Arc<dyn Module>>,
        logs: Arc<LogBus>,
        config: AppConfig,
        runtime: Arc<Runtime>,
        repaint: Arc<dyn Fn() + Send + Sync>,
        store: Option<Arc<Store>>,
    ) -> Arc<Self> {
        let permits = config.max_concurrent_jobs.clamp(1, 8);
        let scope = ScopeService::new(
            &config.authorized_targets,
            config.allow_loopback,
            Arc::clone(&logs),
        );
        let mut inner = Inner {
            max_jobs: config.job_history.clamp(25, 2000),
            ..Inner::default()
        };

        let session = uuid::Uuid::now_v7().to_string();
        if let Some(store) = store.as_ref() {
            let name = format!("Session {}", chrono::Local::now().format("%Y-%m-%d %H:%M"));
            if let Err(err) = store.ensure_session(&session, &name) {
                logs.push(
                    Level::Error,
                    "store",
                    format!("could not create the session: {}", err.brief()),
                );
            }
            if let Ok(removed) = store.prune_sessions(100) {
                if removed > 0 {
                    logs.push(
                        Level::Info,
                        "store",
                        format!("retired {removed} session(s) past the retention window"),
                    );
                }
            }
            match store.recent_operations(inner.max_jobs.min(100)) {
                Ok(rows) => {
                    for (index, row) in rows.iter().enumerate() {
                        if let Some(mut job) = restore_job(row, index as JobId) {
                            if let Ok(findings) = store.findings(&job.uid) {
                                job.findings = findings;
                            }
                            inner.jobs.push(job);
                        }
                    }
                    inner.next_id = inner.jobs.len() as JobId;
                    if !inner.jobs.is_empty() {
                        logs.push(
                            Level::Info,
                            "store",
                            format!("restored {} operation(s) from history", inner.jobs.len()),
                        );
                    }
                }
                Err(err) => logs.push(
                    Level::Warn,
                    "store",
                    format!("could not read history: {}", err.brief()),
                ),
            }
        }
        Arc::new(Self {
            modules,
            inner: Mutex::new(inner),
            logs,
            runtime,
            semaphore: Mutex::new(Arc::new(Semaphore::new(permits))),
            config: Mutex::new(config),
            scope: Mutex::new(scope),
            store: Mutex::new(store),
            session,
            snapshot: Mutex::new(None),
            repaint,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session
    }

    pub fn store(&self) -> Option<Arc<Store>> {
        self.store.lock().ok().and_then(|guard| guard.clone())
    }

    pub fn modules(&self) -> &[Arc<dyn Module>] {
        &self.modules
    }

    pub fn module(&self, id: &str) -> Option<Arc<dyn Module>> {
        self.modules.iter().find(|m| m.meta().id == id).cloned()
    }

    pub fn config(&self) -> AppConfig {
        self.config
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn set_config(&self, config: AppConfig) {
        let permits = config.max_concurrent_jobs.clamp(1, 8);
        self.logs.set_capacity(config.log_retention);
        if let Ok(mut guard) = self.scope.lock() {
            guard.reconfigure(&config.authorized_targets, config.allow_loopback);
        }
        if let Ok(mut guard) = self.inner.lock() {
            guard.max_jobs = config.job_history.clamp(25, 2000);
            guard.prune();
            guard.revision += 1;
        }
        if let Ok(mut guard) = self.config.lock() {
            *guard = config;
        }
        if let Ok(mut guard) = self.semaphore.lock() {
            *guard = Arc::new(Semaphore::new(permits));
        }
        (self.repaint)();
    }

    pub fn logs(&self) -> Arc<LogBus> {
        Arc::clone(&self.logs)
    }

    /// Authorizes an outbound target through the single scope service and
    /// persists the resulting decision.
    pub fn authorize(&self, target: &str) -> Result<Authorization> {
        let (result, decision) = {
            let guard = self.scope.lock().unwrap_or_else(|err| err.into_inner());
            let result = guard.authorize(target);
            (result, guard.last_decision())
        };
        self.persist_decision(decision);
        result
    }

    /// Authorizes a name carried in a DNS query without requiring it to
    /// resolve to an address.
    pub fn authorize_name(&self, target: &str) -> Result<Authorization> {
        let (result, decision) = {
            let guard = self.scope.lock().unwrap_or_else(|err| err.into_inner());
            let result = guard.authorize_name(target);
            (result, guard.last_decision())
        };
        self.persist_decision(decision);
        result
    }

    /// Most recent scope decisions, oldest first, for the Settings view.
    pub fn scope_decisions(&self) -> Vec<crate::core::scope::Decision> {
        self.scope
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .decisions()
    }

    /// Parsed scope rules as normalized text.
    pub fn scope_rules(&self) -> Vec<String> {
        self.scope
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .rules()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Configured scope lines that cannot be parsed.
    pub fn invalid_scope_rules(&self) -> Vec<String> {
        let entries = self.config().authorized_targets;
        self.scope
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .invalid_rules(&entries)
    }

    /// Queues a module run and returns its job id immediately.
    pub fn submit(self: &Arc<Self>, module: Arc<dyn Module>, params: Params) -> JobId {
        let meta = module.meta();
        let cancel = CancelToken::new();
        let id = {
            let mut guard = self.inner.lock().unwrap_or_else(|err| err.into_inner());
            let id = guard.next_id;
            guard.next_id += 1;
            guard.jobs.push(Job {
                uid: uuid::Uuid::now_v7().to_string(),
                session: self.session.clone(),
                id,
                module_id: meta.id.to_string(),
                module_name: meta.name.to_string(),
                args: params.summary(),
                params: params.clone(),
                status: JobStatus::Queued,
                submitted: SystemTime::now(),
                started: None,
                finished: None,
                progress: None,
                findings: Vec::new(),
                notes: Vec::new(),
                error: None,
                data: serde_json::Value::Null,
                cancel: cancel.clone(),
                log_count: 0,
            });
            guard.revision += 1;
            guard.prune();
            id
        };

        self.logs.push(
            Level::Info,
            "engine",
            format!("#{id} queued — {} ({})", meta.name, params.summary()),
        );
        self.persist_operation(id, true);
        let engine = Arc::clone(self);
        self.runtime
            .spawn(async move { engine.run_job(id, module, params).await });
        (self.repaint)();
        id
    }

    async fn run_job(self: Arc<Self>, id: JobId, module: Arc<dyn Module>, params: Params) {
        let semaphore = self
            .semaphore
            .lock()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|err| Arc::clone(&err.into_inner()));
        let permit = match semaphore.acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                self.finish_failed(id, "job scheduler closed".to_string());
                return;
            }
        };

        let cancel = match self.job(id) {
            Some(job) => job.cancel,
            None => CancelToken::new(),
        };
        if cancel.is_cancelled() {
            self.update_job(id, |job| {
                job.status = JobStatus::Cancelled;
                job.finished = Some(SystemTime::now());
            });
            self.logs.push(
                Level::Warn,
                "engine",
                format!("#{id} cancelled before start"),
            );
            self.persist_operation(id, false);
            (self.repaint)();
            return;
        }

        let name = module.meta().name;
        self.update_job(id, |job| {
            job.status = JobStatus::Running;
            job.started = Some(SystemTime::now());
        });
        self.persist_operation(id, false);
        self.logs
            .push(Level::Info, "engine", format!("#{id} running — {name}"));
        (self.repaint)();

        let context = ModuleContext {
            job_id: id,
            cancel: cancel.clone(),
            engine: Arc::downgrade(&self),
        };
        let result = module.run(&context, &params).await;
        drop(permit);

        match result {
            Ok(output) => {
                let findings = output.findings.len();
                self.update_job(id, |job| {
                    job.status = JobStatus::Done;
                    job.finished = Some(SystemTime::now());
                    job.findings = output.findings;
                    job.notes = output.notes;
                    job.data = output.data;
                    job.progress = None;
                });
                self.persist_operation(id, false);
                self.logs.push(
                    Level::Info,
                    "engine",
                    format!("#{id} completed — {name} ({findings} findings)"),
                );
            }
            Err(err) if err.is_cancelled() || cancel.is_cancelled() => {
                self.update_job(id, |job| {
                    job.status = JobStatus::Cancelled;
                    job.finished = Some(SystemTime::now());
                    job.progress = None;
                });
                self.persist_operation(id, false);
                self.logs
                    .push(Level::Warn, "engine", format!("#{id} cancelled — {name}"));
            }
            Err(err) => {
                let message = err.brief();
                self.logs.push(
                    Level::Error,
                    "engine",
                    format!("#{id} failed — {name}: {message}"),
                );
                self.finish_failed(id, message);
            }
        }
        (self.repaint)();
    }

    fn finish_failed(&self, id: JobId, message: String) {
        self.update_job(id, |job| {
            job.status = JobStatus::Failed;
            job.finished = Some(SystemTime::now());
            job.error = Some(message);
            job.progress = None;
        });
        self.persist_operation(id, false);
        (self.repaint)();
    }

    fn update_job<F: FnOnce(&mut Job)>(&self, id: JobId, mutate: F) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(job) = guard.jobs.iter_mut().find(|job| job.id == id) {
                mutate(job);
                guard.revision += 1;
            }
        }
    }

    /// Writes one operation row (and its findings when terminal) to the store.
    fn persist_operation(&self, id: JobId, insert: bool) {
        let Some(store) = self.store() else {
            return;
        };
        let Some(job) = self.job(id) else {
            return;
        };
        let row = operation_row(&job);
        let result = if insert {
            store.insert_operation(&row)
        } else {
            store.update_operation(&row)
        };
        if let Err(err) = result {
            self.logs.push(
                Level::Error,
                "store",
                format!("could not persist operation #{}: {}", job.id, err.brief()),
            );
            return;
        }
        if job.status.is_terminal() {
            if let Err(err) = store.replace_findings(&job.uid, &job.findings) {
                self.logs.push(
                    Level::Warn,
                    "store",
                    format!(
                        "could not persist findings for #{}: {}",
                        job.id,
                        err.brief()
                    ),
                );
            }
        }
    }

    /// Persists the newest scope decision (allow or deny).
    fn persist_decision(&self, decision: Option<Decision>) {
        let (Some(store), Some(decision)) = (self.store(), decision) else {
            return;
        };
        let addresses = decision
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        if let Err(err) = store.insert_decision(
            &rfc3339(decision.at),
            &decision.target,
            decision.allowed,
            &decision.reason,
            None,
            &addresses,
        ) {
            self.logs.push(
                Level::Warn,
                "store",
                format!("could not persist a scope decision: {}", err.brief()),
            );
        }
    }

    /// Returns the current operation list as a shared snapshot.
    ///
    /// The UI calls this every frame; cloning every finding and its JSON on
    /// each repaint was the single largest per-frame allocation in the old
    /// engine. The snapshot is rebuilt only when a revision counter changes.
    pub fn jobs(&self) -> Arc<Vec<Job>> {
        let revision = self.inner.lock().map(|guard| guard.revision).unwrap_or(0);
        let cached = self.snapshot.lock().ok().and_then(|guard| guard.clone());
        if let Some((cached_revision, list)) = cached {
            if cached_revision == revision {
                return list;
            }
        }
        let (revision, list) = match self.inner.lock() {
            Ok(guard) => (guard.revision, Arc::new(guard.jobs.clone())),
            Err(err) => {
                let guard = err.into_inner();
                (guard.revision, Arc::new(guard.jobs.clone()))
            }
        };
        if let Ok(mut guard) = self.snapshot.lock() {
            *guard = Some((revision, Arc::clone(&list)));
        }
        list
    }

    pub fn job(&self, id: JobId) -> Option<Job> {
        self.inner
            .lock()
            .ok()
            .and_then(|guard| guard.jobs.iter().find(|job| job.id == id).cloned())
    }

    pub fn cancel(&self, id: JobId) {
        self.update_job(id, |job| job.cancel.cancel());
        self.logs.push(
            Level::Warn,
            "engine",
            format!("#{id} cancellation requested"),
        );
        (self.repaint)();
    }

    pub fn cancel_all(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            for job in guard.jobs.iter_mut() {
                if !job.status.is_terminal() {
                    job.cancel.cancel();
                }
            }
        }
        self.logs
            .push(Level::Warn, "engine", "cancellation requested for all jobs");
        (self.repaint)();
    }

    pub fn clear_finished(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.jobs.retain(|job| !job.status.is_terminal());
            guard.revision += 1;
        }
        (self.repaint)();
    }

    pub fn active_count(&self) -> usize {
        self.inner
            .lock()
            .map(|guard| {
                guard
                    .jobs
                    .iter()
                    .filter(|job| !job.status.is_terminal())
                    .count()
            })
            .unwrap_or(0)
    }

    /// Appends a module-emitted log line and counts it against the job.
    pub(crate) fn job_log(&self, id: JobId, level: Level, message: String) {
        let source = self
            .inner
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .jobs
                    .iter()
                    .find(|job| job.id == id)
                    .map(|job| format!("{} #{}", job.module_name, job.id))
            })
            .unwrap_or_else(|| format!("job #{id}"));
        self.logs.push(level, source, message);
        self.update_job(id, |job| job.log_count += 1);
    }

    fn job_progress(&self, id: JobId, done: u32, total: u32) {
        self.update_job(id, |job| job.progress = Some((done, total)));
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            for job in guard.jobs.iter_mut() {
                job.cancel.cancel();
            }
        }
    }
}

/// The handle modules receive to report progress, log and observe cancellation.
pub struct ModuleContext {
    pub job_id: JobId,
    cancel: CancelToken,
    engine: Weak<Engine>,
}

impl ModuleContext {
    pub fn cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Returns `Err(Cancelled)` once cancellation has been requested.
    pub fn check(&self) -> Result<()> {
        if self.cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }

    pub fn cancel_token(&self) -> CancelToken {
        self.cancel.clone()
    }

    pub fn log(&self, level: Level, message: impl Into<String>) {
        if let Some(engine) = self.engine.upgrade() {
            engine.job_log(self.job_id, level, message.into());
        }
    }

    pub fn info(&self, message: impl Into<String>) {
        self.log(Level::Info, message);
    }

    pub fn progress(&self, done: u32, total: u32) {
        if let Some(engine) = self.engine.upgrade() {
            engine.job_progress(self.job_id, done, total);
        }
    }

    pub fn config(&self) -> AppConfig {
        self.engine
            .upgrade()
            .map(|engine| engine.config())
            .unwrap_or_default()
    }

    pub fn jobs(&self) -> Vec<Job> {
        self.engine
            .upgrade()
            .map(|engine| engine.jobs().as_ref().clone())
            .unwrap_or_default()
    }

    /// Authorizes an outbound target through the engine-wide scope service.
    pub fn authorize(&self, target: &str) -> Result<Authorization> {
        let Some(engine) = self.engine.upgrade() else {
            return Err(Error::other("engine is no longer available"));
        };
        engine.authorize(target)
    }

    /// Authorizes a name that is only carried in a query (TXT/MX/NS and
    /// similar) and is not expected to resolve to an address.
    pub fn authorize_name(&self, target: &str) -> Result<Authorization> {
        let Some(engine) = self.engine.upgrade() else {
            return Err(Error::other("engine is no longer available"));
        };
        engine.authorize_name(target)
    }
}

fn status_text(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Queued => "Queued",
        JobStatus::Running => "Running",
        JobStatus::Done => "Done",
        JobStatus::Failed => "Failed",
        JobStatus::Cancelled => "Cancelled",
    }
}

fn parse_status(text: &str) -> Option<JobStatus> {
    match text {
        "Queued" => Some(JobStatus::Queued),
        "Running" => Some(JobStatus::Running),
        "Done" => Some(JobStatus::Done),
        "Failed" => Some(JobStatus::Failed),
        "Cancelled" => Some(JobStatus::Cancelled),
        _ => None,
    }
}

fn rfc3339(at: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(at).to_rfc3339()
}

fn operation_row(job: &Job) -> OperationRow {
    OperationRow {
        id: job.uid.clone(),
        session_id: job.session.clone(),
        module_id: job.module_id.clone(),
        module_name: job.module_name.clone(),
        args: job.args.clone(),
        status: status_text(job.status).to_string(),
        submitted_at: rfc3339(job.submitted),
        started_at: job.started.map(rfc3339),
        finished_at: job.finished.map(rfc3339),
        progress_done: job.progress.map(|(done, _)| done),
        progress_total: job.progress.map(|(_, total)| total),
        error: job.error.clone(),
        data_json: serde_json::to_string(&job.data).unwrap_or_else(|_| "null".to_string()),
    }
}

/// Rebuilds a terminal operation from a stored row. Running rows are not
/// restored because their task no longer exists after a restart.
fn restore_job(row: &OperationRow, id: JobId) -> Option<Job> {
    let status = parse_status(&row.status)?;
    if !status.is_terminal() {
        return None;
    }
    Some(Job {
        uid: row.id.clone(),
        session: row.session_id.clone(),
        id,
        module_id: row.module_id.clone(),
        module_name: row.module_name.clone(),
        args: row.args.clone(),
        params: Params::new(),
        status,
        submitted: crate::store::parse_time(&row.submitted_at).unwrap_or_else(SystemTime::now),
        started: row.started_at.as_deref().and_then(crate::store::parse_time),
        finished: row
            .finished_at
            .as_deref()
            .and_then(crate::store::parse_time),
        progress: None,
        findings: Vec::new(),
        notes: Vec::new(),
        error: row.error.clone(),
        data: serde_json::from_str(&row.data_json).unwrap_or(serde_json::Value::Null),
        cancel: CancelToken::new(),
        log_count: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: JobId, status: JobStatus) -> Job {
        Job {
            uid: format!("op-{id}"),
            session: "test-session".to_string(),
            id,
            module_id: "test".to_string(),
            module_name: "Test".to_string(),
            args: String::new(),
            params: Params::new(),
            status,
            submitted: SystemTime::now(),
            started: None,
            finished: None,
            progress: None,
            findings: Vec::new(),
            notes: Vec::new(),
            error: None,
            data: serde_json::Value::Null,
            cancel: CancelToken::new(),
            log_count: 0,
        }
    }

    #[test]
    fn history_is_bounded_but_never_drops_active_jobs() {
        let mut inner = Inner {
            max_jobs: 2,
            ..Inner::default()
        };
        inner.jobs.push(job(0, JobStatus::Done));
        inner.jobs.push(job(1, JobStatus::Done));
        inner.jobs.push(job(2, JobStatus::Running));
        inner.prune();
        assert_eq!(inner.jobs.len(), 2);
        let ids: Vec<JobId> = inner.jobs.iter().map(|job| job.id).collect();
        assert_eq!(ids, vec![1, 2]);

        let mut inner = Inner {
            max_jobs: 1,
            ..Inner::default()
        };
        inner.jobs.push(job(0, JobStatus::Running));
        inner.jobs.push(job(1, JobStatus::Queued));
        inner.prune();
        assert_eq!(inner.jobs.len(), 2, "active jobs are never evicted");
    }

    #[test]
    fn snapshots_are_shared_until_a_revision_changes() {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime"),
        );
        let engine = Engine::new(
            Vec::new(),
            Arc::new(LogBus::new(64)),
            AppConfig::default(),
            runtime,
            Arc::new(|| {}),
        );
        let first = engine.jobs();
        let second = engine.jobs();
        assert!(Arc::ptr_eq(&first, &second));

        engine.clear_finished();
        let third = engine.jobs();
        assert!(!Arc::ptr_eq(&second, &third));
    }
}
