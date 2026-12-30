//! Durable recurring jobs.
//!
//! A schedule stores the exact parameters chosen in the module form. Firing a
//! schedule still goes through Engine::submit, so scope checks, cancellation,
//! persistence and findings behave exactly like a manual run. Schedules are
//! stored without credential-like parameters and restored in a waiting state:
//! nothing starts on boot unless the app polls a due schedule.

use std::time::{Duration, SystemTime};

use crate::core::Params;

/// One recurring module run.
#[derive(Clone, Debug)]
pub struct ScheduledRun {
    pub id: u64,
    pub module_id: String,
    pub module_name: String,
    pub params: Params,
    pub interval: Duration,
    pub next_run: SystemTime,
    pub runs: u32,
    pub max_runs: u32,
    pub enabled: bool,
}

impl ScheduledRun {
    pub fn label(&self) -> String {
        format!(
            "{} every {}m{}{}",
            self.module_name,
            self.interval.as_secs() / 60,
            if self.max_runs == 0 {
                String::new()
            } else {
                format!(" · {}/{} run(s)", self.runs, self.max_runs)
            },
            if self.enabled { "" } else { " · paused" }
        )
    }
}

/// Scheduler shared by the whole application. The store is the source of truth.
#[derive(Debug, Default)]
pub struct Scheduler {
    runs: Vec<ScheduledRun>,
    next_id: u64,
}

impl Scheduler {
    pub fn new() -> Self {
        Self {
            runs: Vec::new(),
            next_id: 1,
        }
    }

    pub fn list(&self) -> &[ScheduledRun] {
        &self.runs
    }

    /// Restores persisted schedules, moving an overdue next run one interval
    /// past now so opening the application does not replay a backlog.
    pub fn restore(&mut self, runs: Vec<ScheduledRun>, now: SystemTime) {
        self.runs = runs;
        self.runs.sort_by_key(|run| run.id);
        self.next_id = self
            .runs
            .iter()
            .map(|run| run.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        for run in &mut self.runs {
            if run.next_run <= now {
                run.next_run = now + run.interval;
            }
        }
    }

    pub fn get(&self, id: u64) -> Option<&ScheduledRun> {
        self.runs.iter().find(|run| run.id == id)
    }

    pub fn active_count(&self) -> usize {
        self.runs.iter().filter(|run| run.enabled).count()
    }

    pub fn add(
        &mut self,
        module_id: &str,
        module_name: &str,
        params: Params,
        interval: Duration,
        max_runs: u32,
        now: SystemTime,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.runs.push(ScheduledRun {
            id,
            module_id: module_id.to_string(),
            module_name: module_name.to_string(),
            params,
            interval: interval.max(Duration::from_secs(10)),
            next_run: now + interval.max(Duration::from_secs(10)),
            runs: 0,
            max_runs,
            enabled: true,
        });
        id
    }

    /// Returns due runs and advances their next time. A run that has reached
    /// its limit is disabled instead of being returned.
    pub fn take_due(&mut self, now: SystemTime) -> Vec<ScheduledRun> {
        let mut due = Vec::new();
        for run in &mut self.runs {
            if !run.enabled || run.next_run > now {
                continue;
            }
            run.next_run = now + run.interval;
            run.runs = run.runs.saturating_add(1);
            if run.max_runs > 0 && run.runs >= run.max_runs {
                run.enabled = false;
            }
            due.push(run.clone());
        }
        due
    }

    pub fn toggle(&mut self, id: u64) -> bool {
        if let Some(run) = self.runs.iter_mut().find(|run| run.id == id) {
            run.enabled = !run.enabled;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.runs.len();
        self.runs.retain(|run| run.id != id);
        self.runs.len() != before
    }

    pub fn next_due(&self) -> Option<(u64, SystemTime)> {
        self.runs
            .iter()
            .filter(|run| run.enabled)
            .map(|run| (run.id, run.next_run))
            .min_by_key(|(_, at)| *at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fires_only_when_due_and_advances() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(
            "system.info",
            "Host inventory",
            Params::new(),
            Duration::from_secs(60),
            0,
            start,
        );
        assert!(scheduler.take_due(start).is_empty());
        let due = scheduler.take_due(start + Duration::from_secs(61));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);
        assert_eq!(due[0].runs, 1);
        assert!(scheduler
            .take_due(start + Duration::from_secs(62))
            .is_empty());
    }

    #[test]
    fn restores_without_replaying_an_overdue_backlog() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let mut scheduler = Scheduler::new();
        scheduler.restore(
            vec![ScheduledRun {
                id: 7,
                module_id: "system.info".to_string(),
                module_name: "Host inventory".to_string(),
                params: Params::new(),
                interval: Duration::from_secs(60),
                next_run: now - Duration::from_secs(900),
                runs: 2,
                max_runs: 0,
                enabled: true,
            }],
            now,
        );
        assert_eq!(scheduler.active_count(), 1);
        assert!(scheduler.take_due(now).is_empty());
        assert_eq!(scheduler.list()[0].next_run, now + Duration::from_secs(60));
        assert_eq!(
            scheduler.add("x", "X", Params::new(), Duration::from_secs(60), 0, now),
            8
        );
    }

    #[test]
    fn stops_at_the_run_limit() {
        let start = SystemTime::UNIX_EPOCH;
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(
            "system.info",
            "Host inventory",
            Params::new(),
            Duration::from_secs(10),
            2,
            start,
        );
        assert_eq!(scheduler.take_due(start + Duration::from_secs(11)).len(), 1);
        assert_eq!(scheduler.take_due(start + Duration::from_secs(22)).len(), 1);
        assert!(scheduler
            .take_due(start + Duration::from_secs(40))
            .is_empty());
        assert!(!scheduler.list()[0].enabled);
        assert!(scheduler.toggle(id));
        assert!(scheduler.active_count() == 1);
        assert!(scheduler.remove(id));
        assert!(scheduler.list().is_empty());
    }
}
