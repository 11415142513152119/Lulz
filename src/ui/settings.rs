use egui::{vec2, Color32, RichText};

use crate::app::LulzApp;
use crate::core::config::{AppConfig, UiMode};
use crate::ui::theme::Palette;
use crate::ui::widgets;
use crate::utils::parse_hex_color;

pub struct SettingsState {
    pub draft: AppConfig,
    pub targets: String,
    pub status: Option<(String, bool)>,
}

impl SettingsState {
    pub fn new(cfg: &AppConfig) -> Self {
        Self {
            draft: cfg.clone(),
            targets: cfg.authorized_targets.join("\n"),
            status: None,
        }
    }

    pub fn sync(&mut self, cfg: &AppConfig) {
        self.draft = cfg.clone();
        self.targets = cfg.authorized_targets.join("\n");
    }
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    let mut save = false;
    let mut reload = false;
    let mut defaults = false;
    let mut mode_change: Option<UiMode> = None;

    let scroll_height = (ui.available_height() - 82.0).max(160.0);
    egui::ScrollArea::vertical()
        .max_height(scroll_height)
        .auto_shrink([false, true])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show(ui, |ui| {
    ui.label(
        RichText::new("SETTINGS")
            .size(9.5)
            .color(palette.dim)
            .monospace(),
    );
    ui.add(
        egui::Label::new(
            RichText::new(format!(
                "persisted at {} — changes apply to future jobs only",
                app.paths.config.display()
            ))
            .size(10.0)
            .color(palette.dim)
            .monospace(),
        )
        .wrap(),
    );
    ui.add_space(6.0);

    ui.columns(2, |columns| {
        let left = &mut columns[0];
        widgets::card(left, palette, "interface mode", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "two presentations, one engine and one scope gate. switching applies immediately and is persisted.",
                    )
                    .size(9.5)
                    .color(palette.dim)
                    .monospace(),
                )
                .wrap(),
            );
            ui.add_space(3.0);
            let current = app.cfg.ui_mode();
            for mode in [UiMode::Skid, UiMode::LulzSec] {
                ui.horizontal(|ui| {
                    let label = format!("{} // {}", mode.label(), mode.slug());
                    if widgets::button(ui, &label, if current == mode { palette.accent } else { palette.dim }) {
                        mode_change = Some(mode);
                    }
                    if current == mode {
                        widgets::chip(ui, "active", palette.accent);
                    }
                });
                ui.label(
                    RichText::new(mode.detail())
                        .size(9.0)
                        .color(palette.faint)
                        .monospace(),
                );
                ui.add_space(2.0);
            }
        });

        left.add_space(8.0);
        widgets::card(left, palette, "visual identity", |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("accent")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut app.settings.draft.accent)
                        .desired_width(110.0),
                );
                match parse_hex_color(&app.settings.draft.accent) {
                    Some((r, g, b)) => {
                        let color = Color32::from_rgb(r, g, b);
                        widgets::chip(ui, "valid", palette.accent);
                        let (rect, _) = ui.allocate_exact_size(vec2(24.0, 16.0), egui::Sense::hover());
                        ui.painter().rect_filled(rect, 0.0, color);
                    }
                    None => {
                        widgets::chip(ui, "invalid hex", palette.danger);
                    }
                }
            });
            ui.add_space(4.0);
            ui.checkbox(&mut app.settings.draft.scanlines, "scanline sweep");
            ui.checkbox(&mut app.settings.draft.noise, "crt noise");
            ui.checkbox(&mut app.settings.draft.glitch, "horizontal glitch");
            ui.checkbox(&mut app.settings.draft.reduced_motion, "reduced motion");
            ui.add(
                egui::Slider::new(&mut app.settings.draft.animation_fps, 8..=60)
                    .text("animation fps cap"),
            );
            ui.label(
                RichText::new(
                    "the mask pauses automatically while the window is unfocused or minimised",
                )
                .size(9.5)
                .color(Color32::from_rgb(0x55, 0x55, 0x55))
                .monospace(),
            );
        });

        left.add_space(8.0);
        widgets::card(left, palette, "identity carrier", |ui| {
            let color = if app.texture.ready() {
                palette.accent
            } else {
                palette.dim
            };
            ui.add(
                egui::Label::new(
                    RichText::new(app.texture.status())
                        .size(10.5)
                        .color(color)
                        .monospace(),
                )
                .wrap(),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(app.anon.video_status())
                        .size(9.0)
                        .color(palette.faint)
                        .monospace(),
                )
                .wrap(),
            );
            if let Some(source) = app.texture.source() {
                ui.add(
                    egui::Label::new(
                        RichText::new(source.display().to_string())
                            .size(9.5)
                            .color(Color32::from_rgb(0x55, 0x55, 0x55))
                            .monospace(),
                    )
                    .wrap(),
                );
            }
            ui.checkbox(
                &mut app.settings.draft.mask_texture_layer,
                "draw the base texture behind the glyphs",
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("image")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                let mut path = app.settings.draft.mask_texture.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut path)
                            .hint_text("assets/mask.png")
                            .desired_width(190.0),
                    )
                    .changed()
                {
                    app.settings.draft.mask_texture = if path.trim().is_empty() {
                        None
                    } else {
                        Some(path)
                    };
                }
            });
            let mut reload_texture = false;
            ui.horizontal(|ui| {
                reload_texture = widgets::button(ui, "reload texture", palette.accent);
            });
            if reload_texture {
                let configured = app.settings.draft.mask_texture.clone();
                app.texture
                    .reload(ui.ctx(), configured.as_deref());
                app.notify("identity carrier reloaded", app.texture.ready());
            }
            ui.add(
                egui::Label::new(
                    RichText::new("without a usable image the procedural field is drawn")
                        .size(9.5)
                        .color(Color32::from_rgb(0x55, 0x55, 0x55))
                        .monospace(),
                )
                .wrap(),
            );
        });

        left.add_space(8.0);
        widgets::card(left, palette, "performance and jobs", |ui| {
ui.label(
 RichText::new(format!("session {}", app.engine.session_id()))
 .size(9.5)
 .color(palette.dim)
 .monospace(),
);
ui.label(
 RichText::new(match app.engine.store() {
 Some(store) => format!("database {}", store.path().display()),
 None => "database unavailable".to_string(),
 })
 .size(9.5)
 .color(palette.dim)
 .monospace(),
);
ui.horizontal(|ui| {
 ui.label(
 RichText::new("history budget")
 .size(11.0)
 .color(palette.dim)
 .monospace(),
 );
 ui.add(
 egui::DragValue::new(&mut app.settings.draft.job_history)
 .range(25..=2000),
 );
});
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("concurrent jobs")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add(
                    egui::DragValue::new(&mut app.settings.draft.max_concurrent_jobs)
                        .range(1..=8),
                );
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("connect timeout ms")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add(
                    egui::DragValue::new(&mut app.settings.draft.connect_timeout_ms)
                        .range(100..=30_000),
                );
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("port budget")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add(
                    egui::DragValue::new(&mut app.settings.draft.max_scan_ports)
                        .range(1..=4096),
                );
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("scan concurrency")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add(
                    egui::DragValue::new(&mut app.settings.draft.max_scan_concurrency)
                        .range(1..=256),
                );
            });
        });

        let right = &mut columns[1];
        widgets::card(right, palette, "network scope", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "only targets listed here may be inventoried. Entries may be hosts, *.domain wildcards or IPv4 CIDR ranges.",
                    )
                    .size(10.0)
                    .color(palette.dim)
                    .monospace(),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::multiline(&mut app.settings.targets)
                    .desired_rows(5)
                    .hint_text("127.0.0.1\n10.0.0.0/24\n*.lab.internal")
                    .desired_width(f32::INFINITY),
            );
            let lines: Vec<&str> = app
.settings
.targets
.lines()
.map(str::trim)
.filter(|line| !line.is_empty())
.collect();
let mut parsed = Vec::new();
let mut invalid = Vec::new();
for line in &lines {
match crate::core::scope::Rule::parse(line) {
Some(rule) => parsed.push(((*line).to_string(), rule)),
None => invalid.push((*line).to_string()),
}
}
ui.add_space(4.0);
ui.label(
RichText::new(format!(
"parsed scope · {} valid · {} invalid",
parsed.len(),
invalid.len()
))
.size(9.5)
.color(if invalid.is_empty() { palette.dim } else { palette.warn })
.monospace(),
);
let mut remove = None;
for (line, rule) in parsed.iter().take(8) {
ui.horizontal(|ui| {
if widgets::button(ui, "x", palette.faint) {
remove = Some(line.clone());
}
ui.label(
RichText::new(rule.to_string())
.size(10.0)
.color(palette.text)
.monospace(),
);
});
}
if parsed.len() > 8 {
ui.label(
RichText::new(format!("+{} more rule(s)", parsed.len() - 8))
.size(9.0)
.color(palette.faint)
.monospace(),
);
}
if let Some(remove) = remove {
app.settings.targets = app
.settings
.targets
.lines()
.filter(|line| line.trim() != remove)
.collect::<Vec<_>>()
.join("\n");
app.settings.status = Some((
format!("removed scope rule {remove}"),
true,
));
}
for line in invalid.iter().take(4) {
ui.label(
RichText::new(format!("invalid · {line}"))
.size(9.0)
.color(palette.danger)
.monospace(),
);
}
ui.add_space(4.0);
ui.add_space(4.0);
 ui.label(
 RichText::new("lab presets · append explicit CIDRs, then review before saving")
 .size(9.5)
 .color(palette.dim)
 .monospace(),
 );
 ui.horizontal_wrapped(|ui| {
 for (name, entries, enable_loopback) in crate::core::scope::LAB_PRESETS {
 if widgets::button(ui, name, palette.dim) {
 let mut lines: Vec<String> = app
 .settings
 .targets
 .lines()
 .map(str::trim)
 .filter(|line| !line.is_empty())
 .map(ToString::to_string)
 .collect();
 let before = lines.len();
 for entry in *entries {
 if !lines.iter().any(|line| line.eq_ignore_ascii_case(entry)) {
 lines.push((*entry).to_string());
 }
 }
 app.settings.targets = lines.join("\n");
 if *enable_loopback {
 app.settings.draft.allow_loopback = true;
 }
 app.settings.status = Some((
 format!(
 "preset {name}: {} new rule(s) appended; save to activate",
 lines.len().saturating_sub(before)
 ),
 true,
 ));
 }
 }
 });
 ui.checkbox(&mut app.settings.draft.allow_loopback, "allow loopback scanning");
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("dns resolver")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                let mut resolver = app
                    .settings
                    .draft
                    .dns_resolver
                    .clone()
                    .unwrap_or_default();
                if ui
                    .add(egui::TextEdit::singleline(&mut resolver).desired_width(150.0))
                    .changed()
                {
                    app.settings.draft.dns_resolver = if resolver.trim().is_empty() {
                        None
                    } else {
                        Some(resolver)
                    };
                }
            });
            let entries = app
                .settings
                .targets
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count();
            widgets::kv(ui, palette, "entries", &entries.to_string());
            let rules = app.engine.scope_rules();
            widgets::kv(ui, palette, "active rules", &rules.len().to_string());
            let invalid = app.engine.invalid_scope_rules();
            if !invalid.is_empty() {
                ui.label(
                    RichText::new(format!("unparsed: {}", invalid.join(", ")))
                        .size(9.5)
                        .color(palette.warn)
                        .monospace(),
                );
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new("recent decisions")
                    .size(10.0)
                    .color(palette.dim)
                    .monospace(),
            );
            let decisions = app.engine.scope_decisions();
            if decisions.is_empty() {
                ui.label(
                    RichText::new("none yet")
                        .size(9.5)
                        .color(palette.dim)
                        .monospace(),
                );
            } else {
                for decision in decisions.iter().rev().take(4) {
                    let (verdict, color) = if decision.allowed {
                        ("ALLOW", palette.dim)
                    } else {
                        ("DENY", palette.warn)
                    };
                    let age = decision
                        .at
                        .elapsed()
                        .map(|elapsed| elapsed.as_secs())
                        .unwrap_or(0);
                    let addresses = if decision.addresses.is_empty() {
                        "no lookup".to_string()
                    } else {
                        decision
                            .addresses
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    ui.label(
                        RichText::new(format!("{verdict} {}", decision.target))
                            .size(9.5)
                            .color(color)
                            .monospace(),
                    )
                    .on_hover_text(format!("{} · {addresses} · {age}s ago", decision.reason));
                }
            }
        });

        right.add_space(8.0);
        widgets::card(right, palette, "logging and export", |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("log level")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                let current = app.settings.draft.log_level.clone();
                egui::ComboBox::from_id_salt("log-level")
                    .selected_text(current.clone())
                    .show_ui(ui, |ui| {
                        for level in ["trace", "debug", "info", "warn", "error"] {
                            ui.selectable_value(
                                &mut app.settings.draft.log_level,
                                level.to_string(),
                                level,
                            );
                        }
                    });
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("log retention")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add(
                    egui::DragValue::new(&mut app.settings.draft.log_retention)
                        .range(200..=100_000),
                );
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("export directory")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                let mut directory = app
                    .settings
                    .draft
                    .export_dir
                    .clone()
                    .unwrap_or_default();
                if ui
                    .add(egui::TextEdit::singleline(&mut directory).desired_width(200.0))
                    .changed()
                {
                    app.settings.draft.export_dir = if directory.trim().is_empty() {
                        None
                    } else {
                        Some(directory)
                    };
                }
            });
            widgets::kv(
                ui,
                palette,
                "default",
                &app.paths.reports.display().to_string(),
            );
        });
    });

        });

    if let Some(mode) = mode_change {
        app.set_ui_mode(mode);
    }

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        if widgets::button(ui, "save configuration", palette.accent) {
            save = true;
        }
        if widgets::button(ui, "reload from disk", palette.dim) {
            reload = true;
        }
        if widgets::button(ui, "reset draft to defaults", palette.warn) {
            defaults = true;
        }
    });

    if let Some((message, ok)) = app.settings.status.clone() {
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "{} {message}",
                    if ok { "[ ok ]" } else { "[fail]" }
                ))
                .size(10.5)
                .color(if ok { palette.accent } else { palette.danger })
                .monospace(),
            )
            .wrap(),
        );
    }

    if defaults {
        app.settings.sync(&AppConfig::default());
        app.settings.status = Some((
            "defaults loaded into the draft (not saved)".to_string(),
            true,
        ));
    }

    if reload {
        let (cfg, warning) = AppConfig::load(&app.paths.config);
        app.cfg = cfg.clone();
        app.engine.set_config(cfg.clone());
        app.settings.sync(&cfg);
        app.settings.status = Some((
            warning.unwrap_or_else(|| "reloaded from disk".to_string()),
            true,
        ));
    }

    if save {
        let mut draft = app.settings.draft.clone();
        draft.authorized_targets = app
            .settings
            .targets
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();

        let validation = if parse_hex_color(&draft.accent).is_none() {
            Some("accent must be a #RRGGBB value".to_string())
        } else {
            draft.normalize()
        };

        match validation {
            Some(message) => {
                app.settings.status = Some((message, false));
                app.notify("configuration not saved: fix the highlighted value", false);
            }
            None => match draft.save(&app.paths.config) {
                Ok(()) => {
                    app.cfg = draft.clone();
                    app.engine.set_config(draft.clone());
                    app.settings.draft = draft;
                    app.engine.logs().push(
                        crate::core::logbus::Level::Info,
                        "settings",
                        format!("configuration saved to {}", app.paths.config.display()),
                    );
                    app.settings.status =
                        Some((format!("saved to {}", app.paths.config.display()), true));
                    app.notify("configuration saved", true);
                }
                Err(err) => {
                    app.settings.status = Some((format!("could not save: {err}"), false));
                    app.notify("configuration save failed", false);
                }
            },
        }
    }
}
