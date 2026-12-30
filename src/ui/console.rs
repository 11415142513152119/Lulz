use std::sync::Arc;

use egui::{vec2, Color32, RichText};

use crate::app::LulzApp;
use crate::core::logbus::{Level, LogEntry};
use crate::engine::JobStatus;
use crate::modules::Finding;
use crate::store::{OperationRow, SessionRow};
use crate::ui::theme::Palette;
use crate::ui::widgets;
use crate::utils::{fmt_clock, fmt_duration, truncate};

pub struct ConsoleState {
    pub search: String,
    pub min_level: Level,
    pub follow: bool,
    pub history_sessions: Vec<SessionRow>,
    pub history_session: Option<String>,
    pub history_ops: Vec<OperationRow>,
    pub history_ops_for: Option<String>,
    pub history_open: Option<String>,
    pub history_findings: Vec<Finding>,
    pub history_baseline: Option<String>,
    pub history_baseline_findings: Vec<Finding>,
    pub history_refreshed: f64,
}

impl ConsoleState {
    pub fn new() -> Self {
        Self {
            search: String::new(),
            min_level: Level::Info,
            follow: true,
            history_sessions: Vec::new(),
            history_session: None,
            history_ops: Vec::new(),
            history_ops_for: None,
            history_open: None,
            history_findings: Vec::new(),
            history_baseline: None,
            history_baseline_findings: Vec::new(),
            history_refreshed: -100.0,
        }
    }
}

impl Default for ConsoleState {
    fn default() -> Self {
        Self::new()
    }
}

fn level_color(palette: &Palette, level: Level) -> Color32 {
    match level {
        Level::Trace => Color32::from_rgb(0x44, 0x44, 0x44),
        Level::Debug => palette.dim,
        Level::Info => Color32::from_rgb(0xB0, 0xB0, 0xB0),
        Level::Warn => palette.warn,
        Level::Error => palette.danger,
    }
}

fn format_entry(entry: &LogEntry) -> String {
    format!(
        "{} {:<5} {:<28} {}",
        fmt_clock(entry.at),
        entry.level.label(),
        truncate(&entry.source, 28),
        entry.message
    )
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    let engine = Arc::clone(&app.engine);
    let logs = engine.logs();
    let entries = logs.snapshot();
    let jobs = engine.jobs();
    let store = engine.store();
    let session_now = engine.session_id().to_string();
    let now = app.clock;
    if let Some(store) = store.as_ref() {
        if now - app.console.history_refreshed > 5.0 {
            if let Ok(rows) = store.sessions(50) {
                app.console.history_sessions = rows;
            }
            app.console.history_refreshed = now;
        }
        if app.console.history_session.is_none() {
            app.console.history_session = app
                .console
                .history_sessions
                .iter()
                .find(|row| row.id == session_now)
                .or_else(|| app.console.history_sessions.first())
                .map(|row| row.id.clone());
        }
        let selected = app.console.history_session.clone();
        if selected.is_some() && app.console.history_ops_for != selected {
            if let Some(id) = selected.as_deref() {
                app.console.history_ops = store.operations_for_session(id, 50).unwrap_or_default();
            }
            app.console.history_ops_for = selected;
            app.console.history_open = None;
            app.console.history_findings.clear();
        }
    }
    let mut history_choice = app.console.history_session.clone();
    let mut history_click: Option<String> = None;
    let mut baseline_click = false;
    let mut baseline_clear = false;

    let mut search = app.console.search.clone();
    let mut min_level = app.console.min_level;
    let mut follow = app.console.follow;
    let mut clear_requested = false;
    let mut copy_text: Option<String> = None;
    let mut cancel_job: Option<u64> = None;
    let mut clear_finished = false;

    ui.horizontal(|ui| {
        ui.label(
            RichText::new("OPERATIONS CONSOLE")
                .size(9.5)
                .color(palette.dim)
                .monospace(),
        );
        ui.add_space(8.0);
        ui.add(
            egui::TextEdit::singleline(&mut search)
                .hint_text("filter text")
                .desired_width(220.0),
        );
        for level in Level::ALL {
            let color = if min_level == level {
                level_color(palette, level)
            } else {
                palette.dim
            };
            if widgets::button(ui, level.label(), color) {
                min_level = level;
            }
        }
        ui.checkbox(&mut follow, "follow");
        if widgets::button(ui, "copy view", palette.accent) {
            let text = entries
                .iter()
                .filter(|entry| entry.level.allows(min_level))
                .filter(|entry| {
                    search.trim().is_empty()
                        || entry
                            .message
                            .to_ascii_lowercase()
                            .contains(&search.trim().to_ascii_lowercase())
                        || entry
                            .source
                            .to_ascii_lowercase()
                            .contains(&search.trim().to_ascii_lowercase())
                })
                .map(format_entry)
                .collect::<Vec<_>>()
                .join("\n");
            copy_text = Some(text);
        }
        if widgets::button(ui, "clear log", palette.warn) {
            clear_requested = true;
        }
    });

    ui.add_space(6.0);
    ui.horizontal_top(|ui| {
        let job_width = 320.0f32.min(ui.available_width() * 0.35);
        let log_width = (ui.available_width() - job_width - 10.0).max(320.0);

        ui.allocate_ui_with_layout(
            vec2(log_width, ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                egui::Frame::default()
                    .fill(Color32::from_rgb(0x07, 0x07, 0x07))
                    .stroke(egui::Stroke::new(1.0, palette.line))
                    .inner_margin(egui::Margin::same(8.0))
                    .show(ui, |ui| {
                        let visible = entries
                            .iter()
                            .filter(|entry| entry.level.allows(min_level))
                            .filter(|entry| {
                                let needle = search.trim().to_ascii_lowercase();
                                needle.is_empty()
                                    || entry.message.to_ascii_lowercase().contains(&needle)
                                    || entry.source.to_ascii_lowercase().contains(&needle)
                            })
                            .count();
                        ui.label(
                            RichText::new(format!("{visible} of {} entries shown", entries.len()))
                                .size(9.5)
                                .color(palette.dim)
                                .monospace(),
                        );
                        ui.add_space(4.0);
                        egui::ScrollArea::vertical()
                            .id_salt("console-log")
                            .stick_to_bottom(follow)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for entry in entries.iter() {
                                    if !entry.level.allows(min_level) {
                                        continue;
                                    }
                                    let needle = search.trim().to_ascii_lowercase();
                                    if !needle.is_empty()
                                        && !entry.message.to_ascii_lowercase().contains(&needle)
                                        && !entry.source.to_ascii_lowercase().contains(&needle)
                                    {
                                        continue;
                                    }
                                    let color = level_color(palette, entry.level);
                                    // Fixed columns keep timestamps and levels aligned;
                                    // the message elides instead of wrapping mid-row.
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            vec2(58.0, 15.0),
                                            egui::Label::new(
                                                RichText::new(fmt_clock(entry.at))
                                                    .size(9.5)
                                                    .color(palette.faint)
                                                    .monospace(),
                                            ),
                                        );
                                        ui.add_sized(
                                            vec2(46.0, 15.0),
                                            egui::Label::new(
                                                RichText::new(entry.level.label())
                                                    .size(9.5)
                                                    .color(color)
                                                    .monospace(),
                                            ),
                                        );
                                        ui.add_sized(
                                            vec2(150.0, 15.0),
                                            egui::Label::new(
                                                RichText::new(truncate(&entry.source, 22))
                                                    .size(9.5)
                                                    .color(palette.dim)
                                                    .monospace(),
                                            )
                                            .truncate(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&entry.message)
                                                    .size(10.0)
                                                    .color(palette.text)
                                                    .monospace(),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&entry.message);
                                    });
                                }
                                if visible == 0 {
                                    ui.label(
                                        RichText::new("no entries match the filter")
                                            .size(11.0)
                                            .color(palette.dim)
                                            .monospace(),
                                    );
                                }
                            });
                    });
            },
        );

        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                widgets::card(ui, palette, "stored history", |ui| {
                    let selected_text = history_choice
                        .as_ref()
                        .and_then(|id| {
                            app.console
                                .history_sessions
                                .iter()
                                .find(|row| &row.id == id)
                        })
                        .map(|row| {
                            format!("{} · {} op(s)", truncate(&row.name, 22), row.operations)
                        })
                        .unwrap_or_else(|| "no stored sessions".to_string());
                    egui::ComboBox::from_id_salt("console-history-session")
                        .selected_text(selected_text)
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for row in app.console.history_sessions.iter().take(50) {
                                ui.selectable_value(
                                    &mut history_choice,
                                    Some(row.id.clone()),
                                    format!(
                                        "{} · {} op(s)",
                                        truncate(&row.name, 26),
                                        row.operations
                                    ),
                                );
                            }
                        });
                    ui.add_space(4.0);
                    if app.console.history_ops.is_empty() {
                        ui.label(
                            RichText::new("no operations recorded for this session")
                                .size(9.0)
                                .color(palette.faint)
                                .monospace(),
                        );
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("console-history-ops")
                            .max_height(150.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for op in app.console.history_ops.iter() {
                                    let selected =
                                        app.console.history_open.as_deref() == Some(op.id.as_str());
                                    let text = format!(
                                        "#{} {} · {}",
                                        op.id,
                                        truncate(&op.module_name, 18),
                                        op.status
                                    );
                                    if ui
                                        .selectable_label(
                                            selected,
                                            RichText::new(text).size(9.5).monospace(),
                                        )
                                        .clicked()
                                    {
                                        history_click = Some(op.id.clone());
                                    }
                                }
                            });
                    }
                    if app.console.history_open.is_some() {
                        ui.horizontal(|ui| {
                            if widgets::button(ui, "set baseline", palette.dim) {
                                baseline_click = true;
                            }
                            if app.console.history_baseline.is_some()
                                && widgets::button(ui, "clear baseline", palette.faint)
                            {
                                baseline_clear = true;
                            }
                        });
                    }
                    if let Some(open) = app.console.history_open.as_deref() {
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(format!("findings · {}", truncate(open, 18)))
                                .size(8.5)
                                .color(palette.faint)
                                .monospace(),
                        );
                        let diff_available = app
                            .console
                            .history_baseline
                            .as_deref()
                            .zip(app.console.history_open.as_deref())
                            .map(|(base, open)| base != open)
                            .unwrap_or(false)
                            && !app.console.history_baseline_findings.is_empty();
                        if app.console.history_findings.is_empty() && !diff_available {
                            ui.label(
                                RichText::new("no findings recorded")
                                    .size(9.0)
                                    .color(palette.faint)
                                    .monospace(),
                            );
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("console-history-findings")
                                .max_height(150.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if let (Some(base), Some(open)) = (
                                        app.console.history_baseline.as_deref(),
                                        app.console.history_open.as_deref(),
                                    ) {
                                        if base != open {
                                            let rows = crate::core::diff::findings(
                                                &app.console.history_baseline_findings,
                                                &app.console.history_findings,
                                            );
                                            ui.label(
                                                RichText::new(format!(
                                                    "diff · {} → {}",
                                                    truncate(base, 12),
                                                    truncate(open, 12)
                                                ))
                                                .size(8.5)
                                                .color(palette.faint)
                                                .monospace(),
                                            );
                                            if rows.is_empty() {
                                                ui.label(
                                                    RichText::new("no finding changes")
                                                        .size(9.0)
                                                        .color(palette.faint)
                                                        .monospace(),
                                                );
                                            } else {
                                                for row in rows.iter() {
                                                    let color = match row.change {
                                                        crate::core::diff::Change::Added => {
                                                            palette.text
                                                        }
                                                        crate::core::diff::Change::Removed => {
                                                            palette.danger
                                                        }
                                                        crate::core::diff::Change::Changed => {
                                                            palette.warn
                                                        }
                                                    };
                                                    let detail = match row.change {
                                                        crate::core::diff::Change::Added => {
                                                            row.after.clone()
                                                        }
                                                        crate::core::diff::Change::Removed => {
                                                            row.before.clone()
                                                        }
                                                        crate::core::diff::Change::Changed => {
                                                            format!(
                                                                "{} → {}",
                                                                row.before, row.after
                                                            )
                                                        }
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(format!(
                                                                "{} {} · {}",
                                                                row.change.marker(),
                                                                row.change.label(),
                                                                truncate(&detail, 60)
                                                            ))
                                                            .size(9.0)
                                                            .color(color)
                                                            .monospace(),
                                                        )
                                                        .wrap(),
                                                    );
                                                }
                                            }
                                            ui.separator();
                                        }
                                    }
                                    for finding in app.console.history_findings.iter() {
                                        let color = crate::ui::theme::severity_color(
                                            palette,
                                            finding.severity,
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!(
                                                    "{} {} · {}",
                                                    finding.severity.label(),
                                                    finding.label,
                                                    truncate(&finding.value, 54)
                                                ))
                                                .size(9.0)
                                                .color(color)
                                                .monospace(),
                                            )
                                            .wrap(),
                                        )
                                        .on_hover_text(&finding.value);
                                    }
                                });
                        }
                    }
                });
                ui.add_space(6.0);
                widgets::card(ui, palette, "tasks", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if widgets::button(ui, "cancel all", palette.warn) {
                            engine.cancel_all();
                        }
                        if widgets::button(ui, "clear finished", palette.dim) {
                            clear_finished = true;
                        }
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("console-tasks")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let mut rows: Vec<_> = jobs.iter().collect();
                            rows.sort_by(|a, b| b.id.cmp(&a.id));
                            for job in rows.iter().take(40) {
                                let color = match job.status {
                                    JobStatus::Done => palette.accent,
                                    JobStatus::Failed => palette.danger,
                                    JobStatus::Cancelled => palette.warn,
                                    JobStatus::Running => palette.text,
                                    JobStatus::Queued => palette.dim,
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "#{:>3} {:<9}",
                                            job.id,
                                            job.status.label()
                                        ))
                                        .size(10.0)
                                        .color(color)
                                        .monospace(),
                                    );
                                    if !job.status.is_terminal()
                                        && widgets::button(ui, "x", palette.warn)
                                    {
                                        cancel_job = Some(job.id);
                                    }
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "    {}  {}",
                                            truncate(&job.module_name, 24),
                                            job.duration_secs()
                                                .map(|d| format!("{d:.2}s"))
                                                .unwrap_or_else(|| fmt_duration(
                                                    std::time::Duration::ZERO
                                                ))
                                        ))
                                        .size(9.5)
                                        .color(palette.dim)
                                        .monospace(),
                                    )
                                    .wrap(),
                                );
                            }
                            if jobs.is_empty() {
                                ui.label(
                                    RichText::new("no jobs in this session")
                                        .size(11.0)
                                        .color(palette.dim)
                                        .monospace(),
                                );
                            }
                        });
                });
            },
        );
    });

    app.console.search = search;
    app.console.min_level = min_level;
    app.console.follow = follow;

    if history_choice != app.console.history_session {
        let selection = history_choice.clone();
        app.console.history_session = history_choice;
        app.console.history_ops.clear();
        app.console.history_ops_for = None;
        app.console.history_open = None;
        app.console.history_findings.clear();
        app.console.history_baseline = None;
        app.console.history_baseline_findings.clear();
        if let Some(store) = store.as_ref() {
            if let Some(id) = selection.as_deref() {
                match store.operations_for_session(id, 50) {
                    Ok(rows) => app.console.history_ops = rows,
                    Err(err) => app.notify(format!("history · {}", err.brief()), false),
                }
            }
        }
        app.console.history_ops_for = selection;
        ui.ctx().request_repaint();
    }
    if let Some(op_id) = history_click {
        if let Some(store) = store.as_ref() {
            match store.findings(&op_id) {
                Ok(rows) => app.console.history_findings = rows,
                Err(err) => app.notify(format!("history findings · {}", err.brief()), false),
            }
        }
        app.console.history_open = Some(op_id);
        ui.ctx().request_repaint();
    }
    if baseline_clear {
        app.console.history_baseline = None;
        app.console.history_baseline_findings.clear();
        ui.ctx().request_repaint();
    }
    if baseline_click {
        if let Some(id) = app.console.history_open.clone() {
            if let Some(store) = store.as_ref() {
                match store.findings(&id) {
                    Ok(rows) => app.console.history_baseline_findings = rows,
                    Err(err) => {
                        app.notify(format!("baseline · {}", err.brief()), false);
                        app.console.history_baseline_findings.clear();
                    }
                }
            }
            app.console.history_baseline = Some(id);
            ui.ctx().request_repaint();
        }
    }

    if clear_requested {
        logs.clear();
        logs.push(Level::Info, "console", "log history cleared by operator");
    }
    if clear_finished {
        engine.clear_finished();
    }
    if let Some(id) = cancel_job {
        engine.cancel(id);
    }
    if let Some(text) = copy_text {
        if text.is_empty() {
            app.notify("nothing to copy: the view is empty", false);
        } else {
            ui.ctx().copy_text(text);
            app.notify("visible log view copied to the clipboard", true);
        }
    }
}
