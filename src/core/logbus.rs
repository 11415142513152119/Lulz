use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

/// Log severity, ordered from quietest to loudest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub const ALL: [Level; 5] = [
        Level::Trace,
        Level::Debug,
        Level::Info,
        Level::Warn,
        Level::Error,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Level::Trace => "TRACE",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }

    pub fn allows(self, minimum: Level) -> bool {
        self >= minimum
    }
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub at: SystemTime,
    pub level: Level,
    pub source: String,
    pub message: String,
}

/// A bounded, thread-safe ring of log entries.
pub struct LogBus {
    entries: Mutex<Vec<LogEntry>>,
    capacity: AtomicUsize,
}

impl LogBus {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::with_capacity(capacity.min(16_384))),
            capacity: AtomicUsize::new(capacity.max(200)),
        }
    }

    pub fn set_capacity(&self, capacity: usize) {
        self.capacity.store(capacity.max(200), Ordering::Relaxed);
        self.trim();
    }

    pub fn push(&self, level: Level, source: impl Into<String>, message: impl Into<String>) {
        let entry = LogEntry {
            at: SystemTime::now(),
            level,
            source: source.into(),
            message: message.into(),
        };
        let mut guard = self.entries.lock().unwrap_or_else(|err| err.into_inner());
        guard.push(entry);
        let capacity = self.capacity.load(Ordering::Relaxed);
        if guard.len() > capacity {
            let excess = guard.len() - capacity;
            guard.drain(0..excess);
        }
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clear();
    }

    fn trim(&self) {
        let capacity = self.capacity.load(Ordering::Relaxed);
        let mut guard = self.entries.lock().unwrap_or_else(|err| err.into_inner());
        if guard.len() > capacity {
            let excess = guard.len() - capacity;
            guard.drain(0..excess);
        }
    }
}
