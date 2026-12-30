//! Reports: generate JSON, CSV or self-contained HTML from the operations
//! held by the engine, and record the artefact in the database.

use egui::RichText;

use crate::app::LulzApp;
use crate::engine::JobStatus;
use crate::ui::areas::page_header;
use crate::ui::theme::Palette;
use crate::ui::widgets;

const FORMATS: [&str; 4] = ["json", "csv", "html", "pdf"];

pub struct ReportsState {
    pub format: usize,
    pub last: Option<(String, usize)>,
    pub status: Option<(String, bool)>,
}

impl ReportsState {
    pub fn new() -> Self {
        Self {
            format: 3,
            last: None,
            status: None,
        }
    }
}

impl Default for ReportsState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    page_header(
        ui,
        palette,
        "Reports",
        "Generate an evidence-backed report from this session. JSON and CSV carry every operation; HTML and PDF are self-contained briefs with findings.",
    );
    let jobs = app.engine.jobs();
    let done = jobs
        .iter()
        .filter(|job| job.status == JobStatus::Done)
        .count();
    let failed = jobs
        .iter()
        .filter(|job| job.status == JobStatus::Failed)
        .count();
    let findings = jobs.iter().map(|job| job.findings.len()).sum::<usize>();

    ui.horizontal(|ui| {
        for (index, format) in FORMATS.iter().enumerate() {
            let color = if app.reports.format == index {
                palette.accent
            } else {
                palette.dim
            };
            if widgets::button(ui, format, color) {
                app.reports.format = index;
            }
        }
        ui.add_space(8.0);
        widgets::chip(ui, &format!("{} done", done), palette.text);
        widgets::chip(
            ui,
            &format!("{} failed", failed),
            if failed > 0 {
                palette.warn
            } else {
                palette.faint
            },
        );
        widgets::chip(ui, &format!("{} finding(s)", findings), palette.dim);
    });
    ui.add_space(8.0);
    let mut generate = false;
    widgets::card(ui, palette, "generate", |ui| {
        ui.label(
            RichText::new(format!(
                "{} operation(s) will be written as {}",
                jobs.len(),
                FORMATS[app.reports.format].to_ascii_uppercase()
            ))
            .size(11.0)
            .color(palette.text)
            .monospace(),
        );
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "output directory · {}",
                    app.paths.reports.display()
                ))
                .size(9.5)
                .color(palette.faint)
                .monospace(),
            )
            .wrap(),
        );
        if widgets::button(ui, "write report", palette.accent) && !jobs.is_empty() {
            generate = true;
        }
        if jobs.is_empty() {
            ui.label(
                RichText::new("run an operation first — an empty report is not written")
                    .size(10.0)
                    .color(palette.warn)
                    .monospace(),
            );
        }
    });
    ui.add_space(8.0);
    if let Some((path, bytes)) = app.reports.last.as_ref() {
        widgets::card(ui, palette, "last artefact", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(path)
                        .size(10.0)
                        .color(palette.text)
                        .monospace(),
                )
                .wrap(),
            );
            ui.label(
                RichText::new(format!("{} byte(s) · recorded in the reports table", bytes))
                    .size(9.5)
                    .color(palette.faint)
                    .monospace(),
            );
            if widgets::button(ui, "copy path", palette.dim) {
                ui.output_mut(|output| output.copied_text = path.clone());
            }
        });
    }
    widgets::card(ui, palette, "what each format contains", |ui| {
        for (name, text) in [
            ("json", "operations, parameters, findings, data payloads and timing"),
            ("csv", "one row per operation with escaped findings and timing"),
            ("html", "a printable brief: summary table plus findings grouped by operation; no scripts"),
 ("pdf", "a text-only PDF brief with matching findings; built-in fonts, no scripts or external resources"),
        ] {
            widgets::kv(ui, palette, name, text);
        }
    });

    if generate {
        let format = FORMATS[app.reports.format];
        let base = format!(
            "lulz-{}-{}",
            app.engine.session_id().get(..8).unwrap_or("session"),
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        match crate::modules::reporting::write_report(&app.paths.reports, &base, format, &jobs) {
            Ok((path, bytes)) => {
                let mut recorded = true;
                if let Some(store) = app.engine.store() {
                    if let Err(err) = store.record_report(
                        &uuid::Uuid::now_v7().to_string(),
                        app.engine.session_id(),
                        format,
                        &path.display().to_string(),
                    ) {
                        recorded = false;
                        app.reports.status = Some((
                            format!("report written, ledger failed: {}", err.brief()),
                            false,
                        ));
                    }
                }
                app.reports.last = Some((path.display().to_string(), bytes));
                if recorded {
                    app.reports.status =
                        Some((format!("wrote {} ({} bytes)", path.display(), bytes), true));
                }
            }
            Err(err) => app.reports.status = Some((err.brief(), false)),
        }
    }
    if let Some((message, ok)) = app.reports.status.take() {
        app.notify(message, ok);
    }
}
