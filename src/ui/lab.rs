//! Lab Manager: sessions, planned targets and objectives, persisted in SQLite.
//! Planning a target never authorizes it; every module request still has to
//! pass the scope service at execution time.

use egui::{vec2, Color32, RichText};

use crate::app::LulzApp;
use crate::store::{ObjectiveRow, SessionRow, StoreStats, TargetRow};
use crate::ui::areas::page_header;
use crate::ui::theme::Palette;
use crate::ui::widgets;
use crate::utils::truncate;

const PLATFORMS: [&str; 5] = [
    "custom",
    "HTB VPN",
    "TryHackMe VPN",
    "VirtualBox host-only",
    "local loopback",
];

fn preset_for(platform: usize) -> Option<(&'static str, &'static [&'static str], bool)> {
    match platform {
        1 => crate::core::scope::LAB_PRESETS.first().copied(),
        2 => crate::core::scope::LAB_PRESETS.get(1).copied(),
        3 => crate::core::scope::LAB_PRESETS.get(2).copied(),
        4 => crate::core::scope::LAB_PRESETS.get(3).copied(),
        _ => None,
    }
}

pub struct LabState {
    pub target: String,
    pub objective: String,
    pub platform: usize,
    sessions: Vec<SessionRow>,
    targets: Vec<TargetRow>,
    objectives: Vec<ObjectiveRow>,
    stats: Option<StoreStats>,
    loaded: bool,
    last_refresh: f64,
    pub message: Option<(String, bool)>,
}

impl LabState {
    pub fn new() -> Self {
        Self {
            target: String::new(),
            objective: String::new(),
            platform: 0,
            sessions: Vec::new(),
            targets: Vec::new(),
            objectives: Vec::new(),
            stats: None,
            loaded: false,
            last_refresh: -100.0,
            message: None,
        }
    }
}

impl Default for LabState {
    fn default() -> Self {
        Self::new()
    }
}

fn stamp(text: &str) -> String {
    text.get(..19).unwrap_or(text).replace('T', " ")
}

fn classify(value: &str) -> &'static str {
    if value.contains('/') {
        "cidr"
    } else if value.parse::<std::net::Ipv4Addr>().is_ok() {
        "ipv4"
    } else if value.parse::<std::net::Ipv6Addr>().is_ok() {
        "ipv6"
    } else {
        "host"
    }
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    page_header(
        ui,
        palette,
        "Lab Manager",
        "Plan targets and objectives for this session. Planning records intent; scope authorization still happens per request.",
    );
    let store = app.engine.store();
    let session = app.engine.session_id().to_string();
    let now = app.clock;
    if store.is_some() && (!app.lab.loaded || now - app.lab.last_refresh > 3.0) {
        app.lab.last_refresh = now;
        if let Some(store) = store.as_ref() {
            match store.sessions(20) {
                Ok(rows) => {
                    if let Some(row) = rows.first() {
                        app.lab.platform = PLATFORMS
                            .iter()
                            .position(|name| name.eq_ignore_ascii_case(&row.platform))
                            .unwrap_or(0);
                    }
                    app.lab.sessions = rows;
                }
                Err(err) => {
                    app.lab.message = Some((err.brief(), false));
                }
            }
            match store.targets(&session) {
                Ok(rows) => app.lab.targets = rows,
                Err(err) => app.lab.message = Some((err.brief(), false)),
            }
            match store.objectives(&session) {
                Ok(rows) => app.lab.objectives = rows,
                Err(err) => app.lab.message = Some((err.brief(), false)),
            }
            app.lab.stats = store.stats().ok();
        }
        app.lab.loaded = true;
    }

    let mut platform_request: Option<usize> = None;
    let mut seed_preset = false;
    let mut add_target = false;
    let mut remove_target: Option<String> = None;
    let mut add_objective = false;
    let mut toggle_objective: Option<(String, String)> = None;

    ui.horizontal_top(|ui| {
        let width = (ui.available_width() - 12.0) * 0.58;
        ui.allocate_ui_with_layout(
            vec2(width, ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                widgets::card(ui, palette, "current session", |ui| {
                    ui.label(
                        RichText::new(&session)
                            .size(9.5)
                            .color(palette.faint)
                            .monospace(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} target(s) · {} objective(s)",
                            app.lab.targets.len(),
                            app.lab.objectives.len()
                        ))
                        .size(10.5)
                        .color(palette.dim)
                        .monospace(),
                    );
                ui.add_space(4.0);
 ui.label(
 RichText::new("platform")
 .size(9.5)
 .color(palette.dim)
 .monospace(),
 );
 ui.horizontal_wrapped(|ui| {
 for (index, name) in PLATFORMS.iter().enumerate() {
 let selected = app.lab.platform == index;
 if widgets::button(ui, name, if selected { palette.accent } else { palette.dim }) {
 platform_request = Some(index);
 }
 }
 });
 if widgets::button(ui, "seed scope draft", palette.dim) {
 seed_preset = true;
 }
 ui.label(
 RichText::new("seeding appends explicit CIDRs to Settings; review and save before any request is authorized")
 .size(9.0)
 .color(palette.faint)
 .monospace(),
 );
 });
                ui.add_space(6.0);
                widgets::card(ui, palette, "planned targets", |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.lab.target)
                                .hint_text("host, IPv4/IPv6 or CIDR")
                                .desired_width(ui.available_width() - 62.0),
                        );
                        if widgets::button(ui, "add", palette.accent) {
                            add_target = true;
                        }
                    });
                    for target in app.lab.targets.iter() {
                        ui.horizontal(|ui| {
                            widgets::chip(ui, &target.kind, palette.dim);
                            ui.label(
                                RichText::new(&target.value)
                                    .size(10.5)
                                    .color(palette.text)
                                    .monospace(),
                            )
                        .on_hover_text(format!("planned {}", target.created_at));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if widgets::button(ui, "remove", palette.dim) {
                                        remove_target = Some(target.id.clone());
                                    }
                                },
                            );
                        });
                    }
                    if app.lab.targets.is_empty() {
                        ui.label(
                            RichText::new("no planned targets")
                                .size(10.0)
                                .color(palette.faint)
                                .monospace(),
                        );
                    }
                });
                ui.add_space(6.0);
                widgets::card(ui, palette, "objectives", |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.lab.objective)
                                .hint_text("what should this session prove?")
                                .desired_width(ui.available_width() - 62.0),
                        );
                        if widgets::button(ui, "add", palette.accent) {
                            add_objective = true;
                        }
                    });
                    for objective in app.lab.objectives.iter() {
                        ui.horizontal(|ui| {
                            let done = objective.status == "done";
                            widgets::chip(
                                ui,
                                if done { "done" } else { "open" },
                                if done { palette.accent } else { palette.warn },
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&objective.title)
                                        .size(10.5)
                                        .color(if done { palette.dim } else { palette.text })
                                        .monospace(),
                                )
                                .truncate(),
                            )
                            .on_hover_text(format!(
                                "created {} · updated {}",
                                objective.created_at, objective.updated_at
                            ));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if widgets::button(
                                        ui,
                                        if done { "reopen" } else { "close" },
                                        palette.dim,
                                    ) {
                                        toggle_objective = Some((
                                            objective.id.clone(),
                                            if done { "open".to_string() } else { "done".to_string() },
                                        ));
                                    }
                                },
                            );
                        });
                    }
                    if app.lab.objectives.is_empty() {
                        ui.label(
                            RichText::new("no objectives recorded")
                                .size(10.0)
                                .color(palette.faint)
                                .monospace(),
                        );
                    }
                });
            },
        );
        ui.add_space(12.0);
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                widgets::card(ui, palette, "sessions", |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("lab-sessions")
                        .max_height(260.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for row in app.lab.sessions.iter() {
                                let current = row.id == session;
                                ui.horizontal(|ui| {
                                    widgets::chip(
                                        ui,
                                        if current { "current" } else { "stored" },
                                        if current { palette.accent } else { palette.faint },
                                    );
                                    ui.label(
                                        RichText::new(truncate(&row.name, 26))
                                            .size(10.0)
                                            .color(if current { palette.text } else { palette.dim })
                                            .monospace(),
                                    );
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "  {} · {} target(s) · {} objective(s) · {} op(s)",
                                        stamp(&row.created_at),
                                        row.targets,
                                        row.objectives,
                                        row.operations
                                    ))
                                    .size(8.5)
                                    .color(palette.faint)
                                    .monospace(),
                                );
                                ui.add_space(3.0);
                            }
                            if app.lab.sessions.is_empty() {
                                ui.label(
                                    RichText::new("database unavailable or empty")
                                        .size(10.0)
                                        .color(palette.faint)
                                        .monospace(),
                                );
                            }
                        });
                });
                ui.add_space(6.0);
                widgets::card(ui, palette, "database", |ui| {
                    match app.lab.stats {
                        Some(stats) => {
                            if let Some(store) = app.engine.store() {
                                widgets::kv(
                                    ui,
                                    palette,
                                    "schema",
                                    &format!("v{}", store.schema_version().unwrap_or(0)),
                                );
                            }
                            for (key, value) in [
                                ("sessions", stats.sessions),
                                ("operations", stats.operations),
                                ("findings", stats.findings),
                                ("evidence", stats.evidence),
                                ("decisions", stats.decisions),
                                ("reports", stats.reports),
                            ] {
                                widgets::kv(ui, palette, key, &value.to_string());
                            }
                        }
                        None => {
                            ui.label(
                                RichText::new("not connected")
                                    .size(10.0)
                                    .color(palette.warn)
                                    .monospace(),
                            );
                        }
                    }
                });
                ui.add_space(6.0);
                widgets::card(ui, palette, "authorization", |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Listing a target here does not permit traffic. Scope rules in Settings are the only authorization source; an unlisted target is denied at execution and the denial is recorded.",
                            )
                            .size(10.0)
                            .color(palette.dim)
                            .monospace(),
                        )
                        .wrap(),
                    );
                });
            },
        );
    });

    if let Some((message, ok)) = app.lab.message.take() {
        app.notify(format!("lab · {message}"), ok);
    }

    if let Some(store) = store {
        if let Some(index) = platform_request {
            app.lab.platform = index;
            match store.set_session_platform(&session, PLATFORMS[index]) {
                Ok(()) => {
                    app.lab.loaded = false;
                    app.lab.message = Some((format!("platform set to {}", PLATFORMS[index]), true));
                }
                Err(err) => app.lab.message = Some((err.brief(), false)),
            }
        }
        if seed_preset {
            match preset_for(app.lab.platform) {
                Some((name, entries, enable_loopback)) => {
                    let mut lines: Vec<String> = app
                        .settings
                        .targets
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(ToString::to_string)
                        .collect();
                    let before = lines.len();
                    for entry in entries {
                        if !lines.iter().any(|line| line.eq_ignore_ascii_case(entry)) {
                            lines.push((*entry).to_string());
                        }
                    }
                    app.settings.targets = lines.join("\n");
                    if enable_loopback {
                        app.settings.draft.allow_loopback = true;
                    }
                    app.lab.message = Some((
                        format!(
                            "preset {name}: {} scope rule(s) appended; review and save",
                            lines.len().saturating_sub(before)
                        ),
                        true,
                    ));
                }
                None => {
                    app.lab.message = Some((
                        "choose HTB, TryHackMe, VirtualBox or local before seeding".to_string(),
                        false,
                    ))
                }
            }
        }
        if add_target {
            let value = app.lab.target.trim().to_string();
            if value.is_empty() || value.len() > 253 || value.split_whitespace().count() != 1 {
                app.lab.message = Some((
                    "target must be a single host, address or CIDR block".to_string(),
                    false,
                ));
            } else {
                let kind = classify(&value);
                match store.add_target(&session, &value, kind) {
                    Ok(true) => {
                        app.lab.target.clear();
                        app.lab.loaded = false;
                        app.lab.message = Some((
                            format!("target {value} planned · scope still enforced"),
                            true,
                        ));
                    }
                    Ok(false) => {
                        app.lab.message = Some((format!("{value} is already planned"), false))
                    }
                    Err(err) => app.lab.message = Some((err.brief(), false)),
                }
            }
        }
        if let Some(id) = remove_target {
            match store.remove_target(&id) {
                Ok(()) => {
                    app.lab.loaded = false;
                    app.lab.message = Some(("target removed".to_string(), true));
                }
                Err(err) => app.lab.message = Some((err.brief(), false)),
            }
        }
        if add_objective {
            let title = app.lab.objective.trim().to_string();
            if title.is_empty() {
                app.lab.message = Some(("objective needs a title".to_string(), false));
            } else {
                match store.add_objective(&session, &title) {
                    Ok(()) => {
                        app.lab.objective.clear();
                        app.lab.loaded = false;
                        app.lab.message = Some(("objective recorded".to_string(), true));
                    }
                    Err(err) => app.lab.message = Some((err.brief(), false)),
                }
            }
        }
        if let Some((id, status)) = toggle_objective {
            match store.set_objective_status(&id, &status) {
                Ok(()) => {
                    app.lab.loaded = false;
                    app.lab.message = Some((format!("objective marked {status}"), true));
                }
                Err(err) => app.lab.message = Some((err.brief(), false)),
            }
        }
    } else if add_target || add_objective || remove_target.is_some() || toggle_objective.is_some() {
        app.lab.message = Some(("the database is not available".to_string(), false));
    }
    let _ = Color32::TRANSPARENT;
}
