use std::sync::Arc;

use egui::{vec2, RichText};

use crate::animation::mask::MaskOptions;
use crate::app::{LulzApp, Screen};
use crate::core::config::UiMode;
use crate::engine::Job;
use crate::modules::Severity;
use crate::ui::theme::{self, Palette};
use crate::ui::widgets;
use crate::utils::{fmt_bytes, fmt_clock, fmt_duration_secs};

/// Rolling history for the live CPU/memory sparklines.
pub struct DashState {
    pub cpu: Vec<f32>,
    pub mem: Vec<f32>,
}

impl DashState {
    pub fn new() -> Self {
        Self {
            cpu: Vec::new(),
            mem: Vec::new(),
        }
    }

    pub fn push(&mut self, cpu: f32, mem: f32) {
        self.cpu.push(cpu.max(0.0));
        self.mem.push(mem.clamp(0.0, 1.0));
        if self.cpu.len() > 96 {
            self.cpu.remove(0);
        }
        if self.mem.len() > 96 {
            self.mem.remove(0);
        }
    }
}

impl Default for DashState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    if app.cfg.ui_mode() == UiMode::Skid {
        show_skid(app, ui, palette);
        return;
    }

    let engine = Arc::clone(&app.engine);
    let jobs = engine.jobs();

    let mut running: Vec<Job> = jobs
        .iter()
        .filter(|job| !job.status.is_terminal())
        .cloned()
        .collect();
    running.sort_by_key(|job| job.id);

    let mut recent: Vec<Job> = jobs
        .iter()
        .filter(|job| job.status.is_terminal())
        .cloned()
        .collect();
    recent.sort_by(|a, b| b.id.cmp(&a.id));
    recent.truncate(5);

    let mut signals: Vec<(Severity, String, String)> = Vec::new();
    for job in jobs.iter().rev() {
        for finding in job.findings.iter() {
            if finding.severity >= Severity::Warn {
                signals.push((
                    finding.severity,
                    finding.label.clone(),
                    finding.value.clone(),
                ));
            }
        }
        if signals.len() >= 6 {
            break;
        }
    }
    signals.truncate(6);

    let probe = app.probe.snapshot();
    let live = app.live.clone();
    let disks = app.disks.clone();
    let cpu_history = app.dash.cpu.clone();
    let mem_history = app.dash.mem.clone();
    let scope_targets = app.cfg.authorized_targets.len();
    let allow_loopback = app.cfg.allow_loopback;
    let session_start = app.session_start;

    let mut cancel_job: Option<u64> = None;
    let mut launch_module: Option<String> = None;
    let mut open_console = false;

    widgets::card(ui, palette, "anon signal // loop + reel", |ui| {
        let width = ui.available_width();
        let gap = 10.0;
        let height = (width * 0.15).clamp(92.0, 144.0);
        let signal_width = ((width - gap) * 0.62).max(160.0);
        let video_width = (width - gap - signal_width).max(120.0);
        ui.horizontal(|ui| {
            let (signal_rect, _) =
                ui.allocate_exact_size(vec2(signal_width, height), egui::Sense::hover());
            app.anon.draw_signal(ui, signal_rect, palette);
            ui.add_space(gap);
            let (video_rect, _) =
                ui.allocate_exact_size(vec2(video_width, height), egui::Sense::hover());
            app.anon.draw_video(ui, video_rect, palette);
        });
        ui.horizontal_wrapped(|ui| {
            widgets::chip(ui, "GIF // loop", palette.accent);
            widgets::chip(ui, "VID // silent", palette.brand);
            widgets::chip(ui, "offline", palette.faint);
            ui.label(
                RichText::new("local media · no network · no audio · reduced-motion aware")
                    .size(9.0)
                    .color(palette.faint)
                    .monospace(),
            );
        });
    });
    ui.add_space(8.0);

    ui.columns(2, |columns| {
        // ---- left column: host, network, storage -------------------------
        let left = &mut columns[0];
        widgets::card(left, palette, "operations status", |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} running / {} completed",
                        running.len(),
                        jobs.iter().filter(|job| job.status.is_terminal()).count()
                    ))
                    .size(10.5)
                    .color(palette.text)
                    .monospace(),
                );
                widgets::chip(ui, "ui online", palette.brand);
            });
            ui.add_space(5.0);
            widgets::kv(
                ui,
                palette,
                "clock",
                &fmt_clock(std::time::SystemTime::now()),
            );
            widgets::kv(
                ui,
                palette,
                "session",
                &format!(
                    "started {} · host up {}",
                    fmt_clock(session_start),
                    fmt_duration_secs(live.uptime_secs)
                ),
            );
            widgets::kv(
                ui,
                palette,
                "load",
                &format!(
                    "{:.1}%  {}  {} processes",
                    live.cpu_percent,
                    widgets::sparkline(&cpu_history, 18),
                    live.process_count
                ),
            );
            widgets::kv(
                ui,
                palette,
                "memory",
                &format!(
                    "{}  {}  {}",
                    live.mem_summary(),
                    widgets::sparkline(&mem_history, 14),
                    widgets::bar(live.mem_fraction(), 12)
                ),
            );
        });

        left.add_space(8.0);
        widgets::card(left, palette, "host", |ui| {
            widgets::kv(
                ui,
                palette,
                "host",
                &format!("{} logical cores", live.cores),
            );
            widgets::kv(ui, palette, "cpu", &live.cpu_brand);
            widgets::kv(ui, palette, "memory", &live.mem_summary());
            widgets::kv(ui, palette, "processes", &live.process_count.to_string());
            widgets::kv(ui, palette, "uptime", &fmt_duration_secs(live.uptime_secs));
        });

        left.add_space(8.0);
        widgets::card(left, palette, "network posture", |ui| {
            let (status, color) = match probe.up {
                Some(true) => ("reachable", palette.accent),
                Some(false) => ("unreachable", palette.danger),
                None => ("measuring", palette.dim),
            };
            let detail = match (probe.rtt_ms, probe.dns_ms) {
                (Some(rtt), Some(dns)) => format!("rtt {rtt:.1} ms · dns {dns:.1} ms"),
                (Some(rtt), None) => format!("rtt {rtt:.1} ms"),
                _ => probe
                    .error
                    .clone()
                    .unwrap_or_else(|| "no probe result yet".to_string()),
            };
            widgets::kv_colored(ui, palette, "probe", &format!("{status} · {detail}"), color);
            widgets::kv(
                ui,
                palette,
                "checked",
                &crate::utils::fmt_time_opt(probe.checked),
            );
            widgets::kv(
                ui,
                palette,
                "outbound",
                live.outbound_ip.as_deref().unwrap_or("unknown"),
            );
            widgets::kv(
                ui,
                palette,
                "traffic",
                &format!(
                    "rx {} · tx {}",
                    fmt_bytes(live.net_rx),
                    fmt_bytes(live.net_tx)
                ),
            );
            widgets::kv(
                ui,
                palette,
                "scope",
                &format!(
                    "{scope_targets} authorized target(s) · loopback {}",
                    if allow_loopback { "allowed" } else { "blocked" }
                ),
            );
        });

        left.add_space(8.0);
        widgets::card(left, palette, "storage", |ui| {
            if disks.is_empty() {
                ui.label(
                    RichText::new("no disks reported")
                        .size(10.5)
                        .color(palette.dim)
                        .monospace(),
                );
            }
            for (mount, total, available) in disks.iter().take(4) {
                let used = total.saturating_sub(*available);
                let fraction = if *total == 0 {
                    0.0
                } else {
                    used as f32 / *total as f32
                };
                widgets::kv(
                    ui,
                    palette,
                    mount,
                    &format!(
                        "{} free of {}  {}",
                        fmt_bytes(*available),
                        fmt_bytes(*total),
                        widgets::bar(1.0 - fraction, 10)
                    ),
                );
            }
        });

        // ---- right column: identity, operations, signals ----------------
        let right = &mut columns[1];
        widgets::card(right, palette, "identity carrier", |ui| {
            let size = vec2(ui.available_width(), 208.0);
            let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
            app.mask.draw(
                ui,
                rect,
                palette,
                &app.anim,
                MaskOptions {
                    scanlines: app.cfg.scanlines,
                    noise: app.cfg.noise,
                    glitch: app.cfg.glitch,
                    texture: app.cfg.mask_texture_layer,
                    caption: None,
                },
                Some(&app.texture),
            );
        });

        right.add_space(8.0);
        widgets::card(right, palette, "active operations", |ui| {
            if running.is_empty() {
                ui.label(
                    RichText::new("no jobs are running")
                        .size(10.5)
                        .color(palette.dim)
                        .monospace(),
                );
            }
            for job in running.iter() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("#{:<3} {}", job.id, job.module_name))
                            .size(10.5)
                            .color(palette.text)
                            .monospace(),
                    );
                    let progress = job
                        .progress
                        .map(|(done, total)| format!("{done}/{total}"))
                        .or_else(|| {
                            job.progress_fraction()
                                .map(|fraction| format!("{:.0}%", fraction * 100.0))
                        })
                        .unwrap_or_else(|| "…".to_string());
                    ui.label(
                        RichText::new(progress)
                            .size(9.5)
                            .color(palette.dim)
                            .monospace(),
                    );
                    if widgets::button(ui, "cancel", palette.warn) {
                        cancel_job = Some(job.id);
                    }
                });
            }
        });

        right.add_space(8.0);
        if app.scheduler.active_count() > 0 {
            widgets::card(right, palette, "recurring runs", |ui| {
                let now = std::time::SystemTime::now();
                if let Some((_, at)) = app.scheduler.next_due() {
                    let left = at.duration_since(now).map(|d| d.as_secs()).unwrap_or(0);
                    widgets::kv(ui, palette, "next due", &format!("{left}s"));
                }
                for run in app
                    .scheduler
                    .list()
                    .iter()
                    .filter(|run| run.enabled)
                    .take(4)
                {
                    let next = run
                        .next_run
                        .duration_since(now)
                        .map(|left| format!("{}s", left.as_secs()))
                        .unwrap_or_else(|_| "due".to_string());
                    widgets::kv(ui, palette, &run.module_name, &format!("next in {next}"));
                }
                if widgets::button(ui, "manage in module explorer", palette.dim) {
                    app.screen = crate::app::Screen::Modules;
                }
            });
            right.add_space(8.0);
        }
        widgets::card(right, palette, "recent operations", |ui| {
            if recent.is_empty() {
                ui.label(
                    RichText::new("nothing completed yet")
                        .size(10.5)
                        .color(palette.dim)
                        .monospace(),
                );
            }
            for job in recent.iter() {
                let color = if job.status == crate::engine::JobStatus::Done {
                    palette.accent
                } else if job.status == crate::engine::JobStatus::Failed {
                    palette.danger
                } else {
                    palette.warn
                };
                let duration = job
                    .duration_secs()
                    .map(|seconds| format!("{seconds:.2}s"))
                    .unwrap_or_else(|| "-".to_string());
                let clickable = ui
                    .add(
                        egui::Label::new(
                            RichText::new(format!(
                                "#{:<3} {:<22} {:<9} {:>7} · {} findings",
                                job.id,
                                crate::utils::truncate(&job.module_name, 22),
                                job.status.label(),
                                duration,
                                job.findings.len()
                            ))
                            .size(10.0)
                            .color(color)
                            .monospace(),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .on_hover_text("open the operations console");
                if clickable.clicked() {
                    open_console = true;
                }
            }
        });

        right.add_space(8.0);
        widgets::card(right, palette, "security signals", |ui| {
            if signals.is_empty() {
                ui.label(
                    RichText::new("no warnings from completed jobs")
                        .size(10.5)
                        .color(palette.dim)
                        .monospace(),
                );
            }
            for (severity, label, value) in signals.iter() {
                ui.horizontal_wrapped(|ui| {
                    widgets::chip(
                        ui,
                        severity.label(),
                        theme::severity_color(palette, *severity),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "{label}: {}",
                                crate::utils::truncate(value, 90)
                            ))
                            .size(10.0)
                            .color(palette.text)
                            .monospace(),
                        )
                        .wrap(),
                    );
                });
            }
        });

        right.add_space(8.0);
        widgets::card(right, palette, "quick launch", |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut shown = 0;
                for module in engine.modules().iter() {
                    let meta = module.meta();
                    if !meta.params.is_empty() || shown >= 5 {
                        continue;
                    }
                    shown += 1;
                    if widgets::button(ui, meta.name, palette.accent) {
                        launch_module = Some(meta.id.to_string());
                    }
                }
                if shown == 0 {
                    ui.label(
                        RichText::new("no parameterless modules")
                            .size(10.5)
                            .color(palette.dim)
                            .monospace(),
                    );
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{} job(s) in session · traffic counters are cumulative",
                    jobs.len()
                ))
                .size(9.0)
                .color(palette.faint)
                .monospace(),
            );
        });
    });

    if let Some(id) = cancel_job {
        engine.cancel(id);
    }
    if let Some(id) = launch_module {
        if let Some(module) = engine.module(&id) {
            let name = module.meta().name;
            let job = engine.submit(module, crate::core::Params::new());
            app.notify(format!("queued #{job} — {name}"), true);
        }
    }
    if open_console {
        app.screen = crate::app::Screen::Console;
    }
}

/// Skid UI: the same workspace with one obvious path through it. Every area is
/// still reachable from the rail, but the dashboard only carries the decisions
/// an operator needs before starting a session.
fn show_skid(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    let engine = Arc::clone(&app.engine);
    let jobs = engine.jobs();
    let running: Vec<Job> = jobs
        .iter()
        .filter(|job| !job.status.is_terminal())
        .cloned()
        .collect();
    let mut recent: Vec<Job> = jobs
        .iter()
        .filter(|job| job.status.is_terminal())
        .cloned()
        .collect();
    recent.sort_by(|a, b| b.id.cmp(&a.id));
    recent.truncate(4);

    let probe = app.probe.snapshot();
    let live = app.live.clone();
    let scope_targets = app.cfg.authorized_targets.len();
    let allow_loopback = app.cfg.allow_loopback;
    let registered = engine.modules().len();
    let completed = jobs
        .iter()
        .filter(|job| job.status == crate::engine::JobStatus::Done)
        .count();

    let mut navigate: Option<Screen> = None;
    let mut launch_module: Option<String> = None;
    let mut cancel_job: Option<u64> = None;

    let hero_width = ui.available_width();
    let (hero, _) = ui.allocate_exact_size(
        vec2(hero_width, (hero_width * 0.21).clamp(96.0, 158.0)),
        egui::Sense::hover(),
    );
    app.anon.draw_banner(ui, hero, palette);
    ui.add_space(12.0);

    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new("start here")
                .size(24.0)
                .color(palette.text)
                .monospace()
                .strong(),
        );
        widgets::chip(ui, "SKID UI", palette.brand);
        widgets::chip(ui, "simple shell", palette.accent);
    });
    ui.label(
        RichText::new(
            "authorized work only. set the scope once, then choose a lane. nothing runs outside the approved targets.",
        )
        .size(12.0)
        .color(palette.dim)
        .monospace(),
    );
    ui.add_space(10.0);

    ui.columns(3, |columns| {
        widgets::card(&mut columns[0], palette, "scope", |ui| {
            widgets::kv_colored(
                ui,
                palette,
                "approved",
                &format!("{scope_targets} target(s)"),
                palette.text,
            );
            widgets::kv_colored(
                ui,
                palette,
                "loopback",
                if allow_loopback { "allowed" } else { "blocked" },
                if allow_loopback {
                    palette.accent
                } else {
                    palette.dim
                },
            );
            widgets::kv_colored(
                ui,
                palette,
                "scope gate",
                if scope_targets > 0 { "armed" } else { "empty" },
                if scope_targets > 0 {
                    palette.accent
                } else {
                    palette.danger
                },
            );
            if scope_targets == 0 {
                ui.label(
                    RichText::new("open settings to approve a lab target before any active job.")
                        .size(10.0)
                        .color(palette.warn)
                        .monospace(),
                );
            }
        });

        widgets::card(&mut columns[1], palette, "session", |ui| {
            widgets::kv_colored(
                ui,
                palette,
                "jobs",
                &format!("{} running · {} done", running.len(), completed),
                palette.text,
            );
            widgets::kv_colored(
                ui,
                palette,
                "modules",
                &format!("{registered} ready"),
                palette.text,
            );
            widgets::kv_colored(
                ui,
                palette,
                "clock",
                &fmt_clock(std::time::SystemTime::now()),
                palette.text,
            );
            widgets::kv_colored(
                ui,
                palette,
                "uptime",
                &fmt_duration_secs(live.uptime_secs),
                palette.faint,
            );
        });

        widgets::card(&mut columns[2], palette, "network", |ui| {
            let (status, color) = match probe.up {
                Some(true) => ("reachable", palette.accent),
                Some(false) => ("unreachable", palette.danger),
                None => ("measuring", palette.dim),
            };
            widgets::kv_colored(
                ui,
                palette,
                "probe",
                &match probe.rtt_ms {
                    Some(rtt) => format!("{status} · {rtt:.2} ms"),
                    None => status.to_string(),
                },
                color,
            );
            widgets::kv_colored(
                ui,
                palette,
                "route",
                &format!(
                    "rx {} · tx {}",
                    fmt_bytes(live.net_rx),
                    fmt_bytes(live.net_tx)
                ),
                palette.text,
            );
            widgets::kv_colored(
                ui,
                palette,
                "cpu",
                &format!(
                    "{:.1}%  {}",
                    live.cpu_percent,
                    widgets::sparkline(&app.dash.cpu, 16)
                ),
                palette.text,
            );
            widgets::kv_colored(
                ui,
                palette,
                "memory",
                &format!(
                    "{} · {}",
                    live.mem_summary(),
                    widgets::bar(live.mem_fraction(), 10)
                ),
                palette.text,
            );
        });
    });

    ui.add_space(8.0);
    ui.columns(2, |columns| {
        widgets::card(&mut columns[0], palette, "quick lanes", |ui| {
            let lanes = [
                (Screen::Lab, "lab manager", "scope box and lab notes"),
                (Screen::Recon, "reconnaissance", "passive names and dns"),
                (
                    Screen::Enumeration,
                    "enumeration",
                    "local listeners and services",
                ),
                (Screen::Web, "web security", "headers, tls and posture"),
                (Screen::Console, "operations", "jobs and evidence"),
            ];
            for (screen, label, detail) in lanes {
                ui.horizontal(|ui| {
                    if widgets::button(ui, label, palette.accent) {
                        navigate = Some(screen);
                    }
                    ui.label(
                        RichText::new(detail)
                            .size(10.0)
                            .color(palette.faint)
                            .monospace(),
                    );
                });
            }
            if widgets::button(ui, "open module explorer", palette.dim) {
                navigate = Some(Screen::Modules);
            }
        });

        widgets::card(&mut columns[1], palette, "identity plate", |ui| {
            let width = ui.available_width();
            let (rect, _) = ui.allocate_exact_size(vec2(width, 138.0), egui::Sense::hover());
            app.anon.draw_still(ui, rect, palette);
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                widgets::chip(ui, "local art", palette.accent);
                widgets::chip(ui, "no network", palette.faint);
                ui.label(
                    RichText::new(crate::utils::truncate(app.anon.status(), 44))
                        .size(9.0)
                        .color(palette.faint)
                        .monospace(),
                );
            });
        });
    });

    ui.add_space(8.0);
    widgets::card(ui, palette, "recent results", |ui| {
        if recent.is_empty() {
            ui.label(
                RichText::new("no completed jobs yet. pick a lane above or open the lab manager.")
                    .size(11.0)
                    .color(palette.dim)
                    .monospace(),
            );
            return;
        }
        for job in recent.iter() {
            let color = if job.status == crate::engine::JobStatus::Done {
                palette.accent
            } else if job.status == crate::engine::JobStatus::Failed {
                palette.danger
            } else {
                palette.warn
            };
            let duration = job
                .duration_secs()
                .map(|seconds| format!("{seconds:.2}s"))
                .unwrap_or_else(|| "-".to_string());
            ui.horizontal(|ui| {
                widgets::chip(ui, job.status.label(), color);
                ui.label(
                    RichText::new(format!(
                        "{:<22} {:>7} · {} findings",
                        crate::utils::truncate(&job.module_name, 22),
                        duration,
                        job.findings.len()
                    ))
                    .size(11.0)
                    .color(palette.text)
                    .monospace(),
                );
            });
        }
    });

    if !running.is_empty() {
        ui.add_space(8.0);
        widgets::card(ui, palette, "running now", |ui| {
            for job in running.iter() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("#{:<3} {}", job.id, job.module_name))
                            .size(11.0)
                            .color(palette.text)
                            .monospace(),
                    );
                    if widgets::button(ui, "cancel", palette.warn) {
                        cancel_job = Some(job.id);
                    }
                });
            }
        });
    }

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if widgets::button(ui, "open settings", palette.accent) {
            navigate = Some(Screen::Settings);
        }
        if widgets::button(ui, "open reports", palette.dim) {
            navigate = Some(Screen::Reports);
        }
        if let Some(module) = engine
            .modules()
            .iter()
            .find(|module| module.meta().params.is_empty() && module.meta().id == "system.info")
        {
            let name = module.meta().name;
            if widgets::button(ui, "quick host check", palette.dim) {
                launch_module = Some(module.meta().id.to_string());
                let _ = name;
            }
        }
    });

    if let Some(id) = cancel_job {
        engine.cancel(id);
    }
    if let Some(id) = launch_module {
        if let Some(module) = engine.module(&id) {
            let name = module.meta().name;
            let job = engine.submit(module, crate::core::Params::new());
            app.notify(format!("queued #{job} — {name}"), true);
        }
    }
    if let Some(screen) = navigate {
        app.screen = screen;
    }
}
