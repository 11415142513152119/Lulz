//! Shared area pages: category catalogues and the finding-driven assessment
//! view. Every row links to a real module form; nothing here is simulated.

use egui::{vec2, Color32, RichText};

use crate::app::{LulzApp, Screen};
use crate::engine::JobStatus;
use crate::modules::Severity;
use crate::ui::theme::Palette;
use crate::ui::widgets;
use crate::utils::truncate;

pub fn page_header(ui: &mut egui::Ui, palette: &Palette, title: &str, lede: &str) {
    ui.label(
        RichText::new(title.to_uppercase())
            .size(9.5)
            .color(palette.dim)
            .monospace(),
    );
    ui.add_space(3.0);
    ui.add(
        egui::Label::new(
            RichText::new(lede)
                .size(12.5)
                .color(palette.text)
                .monospace(),
        )
        .wrap(),
    );
    ui.add_space(8.0);
    widgets::divider(ui, palette);
    ui.add_space(8.0);
}

fn risk_label(id: &str) -> (&'static str, u8) {
    if id.starts_with("analysis.secret") || id.starts_with("analysis.ioc") {
        ("READ-ONLY · SENSITIVE OUTPUT", 2)
    } else if id.starts_with("network.pcap") {
        ("READ-ONLY · PACKET DATA", 0)
    } else if id.starts_with("network.port")
        || id.starts_with("web.")
        || id.starts_with("crypto.jwt")
    {
        ("ACTIVE · SCOPE REQUIRED", 1)
    } else if id.starts_with("recon.") || id.starts_with("analysis.") {
        ("PASSIVE · LOCAL INPUT", 0)
    } else {
        ("READ-ONLY · LOCAL HOST", 0)
    }
}

/// Lists modules whose ids start with one of the given prefixes and offers
/// a hand-off into the full module form in Module Explorer.
pub fn module_area(
    app: &mut LulzApp,
    ui: &mut egui::Ui,
    palette: &Palette,
    title: &str,
    lede: &str,
    prefixes: &[&str],
) {
    page_header(ui, palette, title, lede);
    let mut open: Option<&'static str> = None;
    ui.horizontal_top(|ui| {
        let width = (ui.available_width() - 12.0) * 0.62;
        ui.allocate_ui_with_layout(
            vec2(width, ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                widgets::card(ui, palette, "module catalogue", |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("area-catalogue")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let mut shown = 0usize;
                            for module in app.engine.modules() {
                                let meta = module.meta();
                                if !prefixes.iter().any(|prefix| meta.id.starts_with(prefix)) {
                                    continue;
                                }
                                shown += 1;
                                let (risk, level) = risk_label(meta.id);
                                ui.horizontal(|ui| {
                                    widgets::chip(
                                        ui,
                                        risk,
                                        match level {
                                            2 => palette.danger,
                                            1 => palette.warn,
                                            _ => palette.dim,
                                        },
                                    );
                                    ui.label(
                                        RichText::new(meta.id)
                                            .size(8.5)
                                            .color(palette.faint)
                                            .monospace(),
                                    );
                                });
                                ui.label(
                                    RichText::new(meta.name)
                                        .size(11.5)
                                        .color(palette.text)
                                        .monospace(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(meta.summary)
                                            .size(10.0)
                                            .color(palette.dim)
                                            .monospace(),
                                    )
                                    .wrap(),
                                );
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} parameter(s)",
                                            meta.params.len()
                                        ))
                                        .size(9.0)
                                        .color(palette.faint)
                                        .monospace(),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if widgets::button(ui, "open form", palette.accent) {
                                                open = Some(meta.id);
                                            }
                                        },
                                    );
                                });
                                ui.add_space(5.0);
                                widgets::divider(ui, palette);
                                ui.add_space(5.0);
                            }
                            if shown == 0 {
                                ui.label(
                                    RichText::new("no modules registered for this area")
                                        .size(10.5)
                                        .color(palette.dim)
                                        .monospace(),
                                );
                            }
                        });
                });
            },
        );
        ui.add_space(12.0);
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                widgets::card(ui, palette, "this session", |ui| {
                    let jobs = app.engine.jobs();
                    for module in app.engine.modules() {
                        let meta = module.meta();
                        if !prefixes.iter().any(|prefix| meta.id.starts_with(prefix)) {
                            continue;
                        }
                        let runs = jobs
                            .iter()
                            .filter(|job| job.module_id == meta.id)
                            .count();
                        let latest = jobs
                            .iter()
                            .filter(|job| job.module_id == meta.id)
                            .max_by_key(|job| job.id);
                        widgets::kv(
                            ui,
                            palette,
                            meta.name,
                            &format!(
                                "{} run(s){}",
                                runs,
                                latest
                                    .map(|job| format!(" · #{} {}", job.id, job.status.label()))
                                    .unwrap_or_default()
                            ),
                        );
                    }
                });
                ui.add_space(6.0);
                widgets::card(ui, palette, "how this area works", |ui| {
                    for line in [
                        "Every outbound request is authorized by the scope service first.",
                        "Forms run in Module Explorer so parameters and live results stay together.",
                        "Operations are persisted with their findings and scope decisions.",
                    ] {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("· {line}"))
                                    .size(10.0)
                                    .color(palette.dim)
                                    .monospace(),
                            )
                            .wrap(),
                        );
                    }
                });
            },
        );
    });
    if let Some(id) = open {
        app.explorer.selected = Some(id);
        app.explorer.category = None;
        app.screen = Screen::Modules;
    }
}

fn severity_color(palette: &Palette, severity: Severity) -> Color32 {
    match severity {
        Severity::High => palette.danger,
        Severity::Warn => palette.warn,
        Severity::Ok => palette.accent,
        Severity::Info => palette.dim,
    }
}

/// Aggregates findings already produced in this session. This is analysis of
/// recorded results, never an automated exploit attempt.
pub fn vulnerability(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    page_header(
        ui,
        palette,
        "Vulnerability Assessment",
        "Review recorded findings by severity, then run the checks that produced them. No exploitation is performed.",
    );
    let jobs = app.engine.jobs();
    let finished = jobs
        .iter()
        .filter(|job| job.status == JobStatus::Done)
        .count();
    let mut high = 0usize;
    let mut warn = 0usize;
    let mut pass = 0usize;
    for job in jobs.iter() {
        for finding in &job.findings {
            match finding.severity {
                Severity::High => high += 1,
                Severity::Warn => warn += 1,
                Severity::Ok => pass += 1,
                Severity::Info => {}
            }
        }
    }
    ui.horizontal(|ui| {
        for (label, value, color) in [
            ("finished", finished.to_string(), palette.text),
            ("high", high.to_string(), palette.danger),
            ("warn", warn.to_string(), palette.warn),
            ("pass", pass.to_string(), palette.accent),
        ] {
            widgets::chip(ui, &format!("{label} {value}"), color);
        }
    });
    ui.add_space(8.0);
    let mut open: Option<&'static str> = None;
    widgets::card(ui, palette, "recorded findings", |ui| {
        let mut visible = 0usize;
        egui::ScrollArea::vertical()
            .id_salt("vuln-findings")
            .max_height(360.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for job in jobs.iter().rev() {
                    for finding in job.findings.iter().filter(|finding| {
                        matches!(finding.severity, Severity::High | Severity::Warn)
                    }) {
                        visible += 1;
                        let color = severity_color(palette, finding.severity);
                        ui.horizontal(|ui| {
                            widgets::chip(ui, finding.severity.label(), color);
                            ui.label(
                                RichText::new(format!(
                                    "#{} {}",
                                    job.id,
                                    truncate(&job.module_name, 26)
                                ))
                                .size(9.5)
                                .color(palette.faint)
                                .monospace(),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{} — {}", finding.label, finding.value))
                                        .size(10.0)
                                        .color(palette.text)
                                        .monospace(),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&finding.value);
                        });
                    }
                }
                if visible == 0 {
                    ui.label(
                        RichText::new(
                            "no warn or high findings recorded yet — run an assessment module",
                        )
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                    );
                }
            });
    });
    ui.add_space(8.0);
    widgets::card(ui, palette, "assessment modules", |ui| {
        for id in [
            "system.audit",
            "system.posture",
            "web.site_audit",
            "analysis.logs",
        ] {
            let Some(module) = app
                .engine
                .modules()
                .iter()
                .find(|module| module.meta().id == id)
            else {
                continue;
            };
            let meta = module.meta();
            ui.horizontal(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(meta.name)
                            .size(10.5)
                            .color(palette.text)
                            .monospace(),
                    )
                    .truncate(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(truncate(meta.summary, 78))
                            .size(9.5)
                            .color(palette.faint)
                            .monospace(),
                    )
                    .truncate(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::button(ui, "open form", palette.accent) {
                        open = Some(meta.id);
                    }
                });
            });
            ui.add_space(2.0);
        }
    });
    if let Some(id) = open {
        app.explorer.selected = Some(id);
        app.explorer.category = None;
        app.screen = Screen::Modules;
    }
}
