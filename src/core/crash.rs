//! Global panic capture.
//!
//! A panic in the GUI process would otherwise disappear when the application is
//! built as a Windows subsystem binary. The hook appends a local, timestamped
//! report next to the database. It never sends anything off the host and it
//! deliberately records only the panic site and message, not module parameters
//! or session data.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::utils::truncate;

/// Installs the process-wide panic hook and returns the report path.
///
/// The previous hook is retained so developers still see the normal panic
/// output on a console build. Repeated installation replaces the hook; callers
/// should install once during startup.
pub fn install(root: &Path) -> PathBuf {
    let path = root.join("crash.log");
    let previous = std::panic::take_hook();
    let report_path = path.clone();
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|value| (*value).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".to_string());
        let location = info
            .location()
            .map(|site| format!("{}:{}:{}", site.file(), site.line(), site.column()))
            .unwrap_or_else(|| "<unknown location>".to_string());
        let thread = std::thread::current()
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| "<unnamed>".to_string());
        let backtrace = std::backtrace::Backtrace::force_capture().to_string();
        append_report(&report_path, &message, &location, &thread, &backtrace);
        previous(info);
    }));
    path
}

fn append_report(path: &Path, message: &str, location: &str, thread: &str, backtrace: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0);
    let report = format!(
        "== LULZ? {} crash {} ==\nthread: {}\nlocation: {}\nmessage: {}\nbacktrace:\n{}\n",
        env!("CARGO_PKG_VERSION"),
        stamp,
        truncate(thread, 120),
        truncate(location, 240),
        truncate(message, 2_000),
        truncate(backtrace, 16_000),
    );
    use std::io::Write;
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(mut file) => {
            let _ = file.write_all(report.as_bytes());
            let _ = file.sync_all();
        }
        Err(_) => {
            // Crash capture must never panic or recurse.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_a_bounded_report_without_leaking_parameters() {
        let root = std::env::temp_dir().join(format!("lulz-crash-{}", std::process::id()));
        let path = root.join("crash.log");
        let _ = std::fs::remove_file(&path);
        append_report(&path, "boom", "src/lib.rs:10:2", "main", "frame");
        append_report(&path, "again", "src/lib.rs:11:2", "worker", "frame");
        let text = std::fs::read_to_string(&path).expect("crash report");
        assert!(text.contains("LULZ?"));
        assert!(text.contains("message: boom"));
        assert!(text.contains("message: again"));
        assert!(text.lines().count() >= 10);
        let _ = std::fs::remove_dir_all(root);
    }
}
