pub mod areas;
pub mod console;
pub mod dashboard;
pub mod evidence;
pub mod explorer;
pub mod lab;
pub mod learning;
pub mod media;
pub mod reports;
pub mod settings;
pub mod startup;
pub mod theme;
pub mod widgets;

use egui::{vec2, Color32, RichText};

use crate::animation::mask::MaskOptions;
use crate::app::{LulzApp, Screen};
use crate::core::config::UiMode;
use crate::engine::JobStatus;
use crate::utils::fmt_clock;

/// Workspace navigation, in the order an engagement normally runs.
const NAV: [(Screen, &str); 14] = [
    (Screen::Dashboard, "dashboard"),
    (Screen::Lab, "lab manager"),
    (Screen::Recon, "reconnaissance"),
    (Screen::Enumeration, "enumeration"),
    (Screen::Vulnerabilities, "vulnerability assessment"),
    (Screen::Web, "web security"),
    (Screen::WindowsAudit, "windows audit"),
    (Screen::LocalAnalysis, "local analysis"),
    (Screen::Modules, "module explorer"),
    (Screen::Console, "operations console"),
    (Screen::Evidence, "evidence manager"),
    (Screen::Learning, "learning center"),
    (Screen::Reports, "reports"),
    (Screen::Settings, "settings"),
];

pub fn shell(app: &mut LulzApp, ctx: &egui::Context) {
    let mode = app.cfg.ui_mode();
    let advanced = mode.is_advanced();
    let accent = crate::utils::color_from_hex(&app.cfg.accent, Color32::from_rgb(0xEF, 0xE9, 0xDE));
    let palette = theme::palette(accent);
    let probe = app.probe.snapshot();
    let jobs = app.engine.jobs();
    let active = jobs.iter().filter(|job| !job.status.is_terminal()).count();
    let completed = jobs
        .iter()
        .filter(|job| job.status == JobStatus::Done)
        .count();
    let registered = app.engine.modules().len();

    egui::TopBottomPanel::top("lulz-topbar")
        .exact_height(if advanced { 44.0 } else { 54.0 })
        .frame(
            egui::Frame::default()
                .fill(Color32::from_rgb(0x08, 0x08, 0x0A))
                .inner_margin(egui::Margin::symmetric(
                    if advanced { 12.0 } else { 16.0 },
                    0.0,
                )),
        )
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(
                    RichText::new("LULZ?")
                        .size(15.0)
                        .color(palette.brand)
                        .monospace(),
                );
                ui.add_space(5.0);
                ui.label(
                    RichText::new("//")
                        .size(10.5)
                        .color(palette.faint)
                        .monospace(),
                );
                ui.add_space(12.0);
                widgets::chip(
                    ui,
                    mode.label(),
                    if advanced {
                        palette.accent
                    } else {
                        palette.brand
                    },
                );
                ui.add_space(10.0);
                ui.label(
                    RichText::new(app.screen.label())
                        .size(if advanced { 9.5 } else { 11.0 })
                        .color(palette.faint)
                        .monospace(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (text, color) = match probe.up {
                        Some(true) => (
                            format!("net {:.0} ms", probe.rtt_ms.unwrap_or(0.0)),
                            palette.text,
                        ),
                        Some(false) => ("net down".to_string(), palette.danger),
                        None => ("net …".to_string(), palette.faint),
                    };
                    widgets::chip(ui, &text, color);
                    widgets::chip(
                        ui,
                        &format!("{active} running"),
                        if active > 0 {
                            palette.text
                        } else {
                            palette.faint
                        },
                    );
                    widgets::chip(ui, &format!("{completed} done"), palette.faint);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(fmt_clock(std::time::SystemTime::now()))
                            .size(10.0)
                            .color(palette.dim)
                            .monospace(),
                    );
                });
            });
        });
    egui::SidePanel::left("lulz-rail")
        .exact_width(if advanced { 212.0 } else { 232.0 })
        .resizable(false)
        .frame(
            egui::Frame::default()
                .fill(Color32::from_rgb(0x07, 0x07, 0x09))
                .inner_margin(egui::Margin::same(10.0)),
        )
        .show(ctx, |ui| {
            if advanced {
                let (rect, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 96.0), egui::Sense::hover());
                app.mask_mini.draw(
                    ui,
                    rect,
                    &palette,
                    &app.anim,
                    MaskOptions {
                        scanlines: false,
                        noise: app.cfg.noise,
                        glitch: app.cfg.glitch,
                        texture: app.cfg.mask_texture_layer,
                        caption: None,
                    },
                    Some(&app.texture),
                );
                widgets::chip(ui, "signal live", palette.brand);
            } else {
                let (rect, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 84.0), egui::Sense::hover());
                app.anon.draw_banner(ui, rect, &palette);
            }

            widgets::divider(ui, &palette);
            widgets::section(ui, &palette, if advanced { "session" } else { "status" });
            if advanced {
                rail_row(
                    ui,
                    &palette,
                    "scope",
                    &format!(
                        "{} target(s)\nloopback {}",
                        app.cfg.authorized_targets.len(),
                        if app.cfg.allow_loopback {
                            "allowed"
                        } else {
                            "blocked"
                        }
                    ),
                    palette.text,
                );
                rail_row(
                    ui,
                    &palette,
                    "modules",
                    &format!("{registered} registered"),
                    palette.text,
                );
                rail_row(
                    ui,
                    &palette,
                    "jobs",
                    &format!("{active} running · {completed} done"),
                    palette.text,
                );
            } else {
                rail_row(
                    ui,
                    &palette,
                    "scope",
                    &format!("{} target(s) approved", app.cfg.authorized_targets.len()),
                    palette.text,
                );
                rail_row(
                    ui,
                    &palette,
                    "workspace",
                    &format!("{registered} modules · {active} running"),
                    palette.text,
                );
            }
            widgets::section(ui, &palette, "workspace");
            for (screen, label) in NAV {
                if nav_row(ui, &palette, label, app.screen == screen, mode) {
                    app.screen = screen;
                }
            }

            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                ui.label(
                    RichText::new(format!("v{} // native rust", env!("CARGO_PKG_VERSION")))
                        .size(9.0)
                        .color(palette.faint)
                        .monospace(),
                );
                ui.label(
                    RichText::new(if advanced {
                        if app.cfg.reduced_motion {
                            "motion reduced"
                        } else {
                            "motion active"
                        }
                    } else {
                        "simple shell // no motion"
                    })
                    .size(9.0)
                    .color(palette.faint)
                    .monospace(),
                );
            });
        });

    egui::CentralPanel::default()
        .frame(
            egui::Frame::default()
                .fill(palette.bg)
                .inner_margin(egui::Margin::same(if advanced { 12.0 } else { 18.0 })),
        )
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("lulz-content")
                .auto_shrink([false, false])
                .show(ui, |ui| match app.screen {
                Screen::Dashboard => dashboard::show(app, ui, &palette),
                Screen::Lab => lab::show(app, ui, &palette),
                Screen::Recon => areas::module_area(
                    app,
                    ui,
                    &palette,
                    "Reconnaissance",
                    "Open-source and DNS observation for authorized names. Passive lookups read local input or public records; active ones require a scope decision.",
                    &["recon.", "network.dns"],
                ),
                Screen::Enumeration => areas::module_area(
                    app,
                    ui,
                    &palette,
                    "Enumeration",
                    "Describe local listening sockets, reachable services and authorized-host behaviour. Every active address is revalidated against the scope before a socket opens.",
                    &["network.listeners", "network.port", "network.connectivity", "network.interfaces", "web.fingerprint", "network.route"],
                ),
                Screen::Vulnerabilities => areas::vulnerability(app, ui, &palette),
                Screen::Web => areas::module_area(
                    app,
                    ui,
                    &palette,
                    "Web Security",
                    "Inspect headers, TLS and site posture on authorized origins. No fuzzing, injection or automated exploitation.",
                    &["web."],
                ),
                Screen::WindowsAudit => areas::module_area(
                    app,
                    ui,
                    &palette,
                    "Windows Audit",
                    "Read-only inspection of local accounts, services, security posture, network configuration, event logs and routes through native Windows APIs.",
                    &["system.accounts", "system.usb_history", "system.services", "system.posture", "system.netconfig", "system.signature", "system.events", "system.audit", "system.info"],
                ),
                Screen::LocalAnalysis => areas::module_area(
                    app,
                    ui,
                    &palette,
                    "Local Analysis",
                    "Inspect files, logs, identifiers, cryptography, packet captures and telemetry without sending their contents anywhere.",
                    &["analysis.", "crypto.", "monitoring.", "network.pcap"],
                ),
                Screen::Modules => explorer::show(app, ui, &palette),
                Screen::Console => console::show(app, ui, &palette),
                Screen::Evidence => evidence::show(app, ui, &palette),
                Screen::Learning => learning::show(app, ui, &palette),
                Screen::Reports => reports::show(app, ui, &palette),
                Screen::Settings => settings::show(app, ui, &palette),
                Screen::Startup => {}
            });
        });

    let toast = app.toast.clone();
    egui::TopBottomPanel::bottom("lulz-status")
        .exact_height(26.0)
        .frame(
            egui::Frame::default()
                .fill(Color32::from_rgb(0x08, 0x08, 0x0A))
                .inner_margin(egui::Margin::symmetric(12.0, 0.0)),
        )
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| match toast {
                Some(toast) => {
                    let color = if toast.ok {
                        palette.accent
                    } else {
                        palette.danger
                    };
                    widgets::chip(ui, if toast.ok { "ok" } else { "fail" }, color);
                    ui.label(
                        RichText::new(toast.message)
                            .size(10.5)
                            .color(palette.text)
                            .monospace(),
                    );
                }
                None => {
                    ui.label(
                        RichText::new(format!(
                            "{} modules ready · scope enforced before every remote request",
                            registered
                        ))
                        .size(9.5)
                        .color(palette.faint)
                        .monospace(),
                    );
                }
            });
        });
}

fn nav_row(
    ui: &mut egui::Ui,
    palette: &theme::Palette,
    label: &str,
    active: bool,
    mode: UiMode,
) -> bool {
    let advanced = mode.is_advanced();
    let (rect, response) = ui.allocate_exact_size(
        vec2(ui.available_width(), if advanced { 16.0 } else { 22.0 }),
        egui::Sense::click(),
    );
    let focused = response.has_focus();
    if active {
        ui.painter().rect_filled(rect, 0.0, palette.panel_high);
        ui.painter().rect_filled(
            egui::Rect::from_min_size(rect.min, vec2(2.0, rect.height())),
            0.0,
            palette.accent,
        );
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, 0.0, Color32::from_rgb(0x0F, 0x0F, 0x12));
    }
    if focused {
        ui.painter()
            .rect_stroke(rect, 0.0, egui::Stroke::new(1.0, palette.accent));
    }
    ui.painter().text(
        egui::pos2(
            rect.left() + if advanced { 9.0 } else { 12.0 },
            rect.center().y,
        ),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::monospace(9.5),
        if active {
            palette.text
        } else if response.hovered() {
            palette.dim
        } else {
            palette.faint
        },
    );
    response.clicked()
        || (focused
            && ui.input(|input| {
                input.key_pressed(egui::Key::Enter) || input.key_pressed(egui::Key::Space)
            }))
}

fn rail_row(ui: &mut egui::Ui, palette: &theme::Palette, key: &str, value: &str, color: Color32) {
    ui.label(
        RichText::new(key.to_uppercase())
            .size(8.5)
            .color(palette.faint)
            .monospace(),
    );
    ui.add(egui::Label::new(RichText::new(value).size(10.0).color(color).monospace()).wrap());
    ui.add_space(5.0);
}
