//! Evidence Manager: seals finished operations into immutable JSON files,
//! records their SHA-256 custody metadata, and verifies hashes on demand.

use egui::{vec2, RichText};

use crate::app::LulzApp;
use crate::engine::Job;
use crate::store::EvidenceRecord;
use crate::ui::areas::page_header;
use crate::ui::theme::Palette;
use crate::ui::widgets;
use crate::utils::truncate;

pub struct EvidenceState {
    pub rows: Vec<EvidenceRecord>,
    pub selected_job: Option<u64>,
    pub status: Option<(String, bool)>,
    loaded: bool,
    last_refresh: f64,
}

impl EvidenceState {
    pub fn new() -> Self {
        Self {
            rows: Vec::new(),
            selected_job: None,
            status: None,
            loaded: false,
            last_refresh: -100.0,
        }
    }

    pub fn invalidate(&mut self) {
        self.loaded = false;
    }
}

impl Default for EvidenceState {
    fn default() -> Self {
        Self::new()
    }
}

fn human_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} kB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    page_header(
        ui,
        palette,
        "Evidence Manager",
        "Seal a finished operation, record its digest and verify that the bytes on disk still match the custody record.",
    );
    let store = app.engine.store();
    let now = app.clock;
    if store.is_some() && (!app.evidence.loaded || now - app.evidence.last_refresh > 4.0) {
        app.evidence.last_refresh = now;
        if let Some(store) = store.as_ref() {
            match store.list_evidence(60) {
                Ok(rows) => app.evidence.rows = rows,
                Err(err) => app.evidence.status = Some((err.brief(), false)),
            }
        }
        app.evidence.loaded = true;
    }

    let jobs = app.engine.jobs();
    let mut finished: Vec<&Job> = jobs.iter().filter(|job| job.status.is_terminal()).collect();
    finished.sort_by(|a, b| b.id.cmp(&a.id));
    if app.evidence.selected_job.is_none() {
        app.evidence.selected_job = finished.first().map(|job| job.id);
    }

    let mut seal_requested = false;
    let mut verify_id: Option<String> = None;
    let mut copy_path: Option<String> = None;

    widgets::card(ui, palette, "seal an operation", |ui| {
        ui.horizontal(|ui| {
            let selected_text = app
                .evidence
                .selected_job
                .and_then(|id| jobs.iter().find(|job| job.id == id))
                .map(|job| {
                    format!(
                        "#{} · {} · {}",
                        job.id,
                        truncate(&job.module_name, 24),
                        job.status.label()
                    )
                })
                .unwrap_or_else(|| "no finished operations".to_string());
            egui::ComboBox::from_id_salt("evidence-operation")
                .selected_text(selected_text)
                .width(340.0)
                .show_ui(ui, |ui| {
                    for job in finished.iter().take(50) {
                        ui.selectable_value(
                            &mut app.evidence.selected_job,
                            Some(job.id),
                            format!(
                                "  #{} {} · {}",
                                job.id,
                                truncate(&job.module_name, 28),
                                job.status.label()
                            ),
                        );
                    }
                });
            if widgets::button(ui, "seal", palette.accent)
                && app.evidence.selected_job.is_some()
                && store.is_some()
            {
                seal_requested = true;
            }
        });
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Sealing writes a JSON snapshot under the data directory and stores the SHA-256 in the custody ledger. The file is never rewritten.",
                )
                .size(9.5)
                .color(palette.faint)
                .monospace(),
            )
            .wrap(),
        );
    });
    ui.add_space(8.0);
    widgets::card(ui, palette, "custody ledger", |ui| {
        ui.horizontal(|ui| {
            widgets::chip(
                ui,
                &format!("{} item(s)", app.evidence.rows.len()),
                palette.dim,
            );
            if widgets::button(ui, "refresh", palette.dim) {
                app.evidence.invalidate();
            }
        });
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt("evidence-ledger")
            .auto_shrink([false, false])
            .max_height(ui.available_height() - 20.0)
            .show(ui, |ui| {
                for record in app.evidence.rows.iter() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(truncate(&record.captured_at, 19))
                                .size(9.0)
                                .color(palette.faint)
                                .monospace(),
                        );
                        ui.label(
                            RichText::new(truncate(&record.source, 22))
                                .size(9.5)
                                .color(palette.text)
                                .monospace(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} · {}…",
                                human_size(record.size),
                                &record.sha256[..record.sha256.len().min(12)]
                            ))
                            .size(9.0)
                            .color(palette.dim)
                            .monospace(),
                        );
                        if widgets::button(ui, "verify", palette.accent) {
                            verify_id = Some(record.id.clone());
                        }
                        if widgets::button(ui, "copy path", palette.dim) {
                            copy_path = Some(record.path.clone());
                        }
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("  {} · {}", record.note, record.path))
                                .size(8.5)
                                .color(palette.faint)
                                .monospace(),
                        )
                        .truncate(),
                    );
                    ui.add_space(2.0);
                }
                if app.evidence.rows.is_empty() {
                    ui.label(
                        RichText::new("no evidence sealed yet")
                            .size(10.5)
                            .color(palette.dim)
                            .monospace(),
                    );
                }
            });
    });

    if seal_requested {
        if let (Some(store), Some(id)) = (store.as_ref(), app.evidence.selected_job) {
            if let Some(job) = jobs.iter().find(|job| job.id == id) {
                match crate::evidence::seal_job(&app.paths.root, app.engine.session_id(), job) {
                    Ok((record, path)) => match store.insert_evidence(&record) {
                        Ok(()) => {
                            app.evidence.status =
                                Some((format!("sealed #{} to {}", job.id, path.display()), true));
                            app.evidence.invalidate();
                        }
                        Err(err) => {
                            app.evidence.status = Some((
                                format!(
                                    "file written to {}, but the ledger failed: {}",
                                    path.display(),
                                    err.brief()
                                ),
                                false,
                            ));
                        }
                    },
                    Err(err) => app.evidence.status = Some((err.brief(), false)),
                }
            }
        }
    }
    if let Some(id) = verify_id {
        if let Some(record) = app.evidence.rows.iter().find(|record| record.id == id) {
            match crate::evidence::digest(std::path::Path::new(&record.path)) {
                Ok(digest) if digest == record.sha256 => {
                    app.evidence.status = Some((
                        format!(
                            "verified · {} matches the ledger",
                            truncate(&record.sha256, 16)
                        ),
                        true,
                    ));
                }
                Ok(digest) => {
                    app.evidence.status = Some((
                        format!(
                            "digest mismatch · ledger {}… · file {}…",
                            truncate(&record.sha256, 12),
                            truncate(&digest, 12)
                        ),
                        false,
                    ));
                }
                Err(err) => app.evidence.status = Some((err.brief(), false)),
            }
        }
    }
    if let Some(path) = copy_path {
        ui.output_mut(|output| output.copied_text = path.clone());
        app.evidence.status = Some((format!("path copied · {path}"), true));
    }
    if let Some((message, ok)) = app.evidence.status.take() {
        app.notify(message, ok);
    }
    let _ = vec2(0.0, 0.0);
}
