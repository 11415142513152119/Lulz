use std::sync::Arc;
use std::time::{Duration, SystemTime};

use egui::Color32;

use crate::animation::mask::{MaskAnim, MaskRenderer};
use crate::animation::texture::MaskTexture;
use crate::capture::Capture;
use crate::core::config::{AppConfig, UiMode};
use crate::core::logbus::{Level, LogBus};
use crate::core::paths::AppPaths;
use crate::core::probe::NetProbe;
use crate::core::sampler::{LiveStats, Sampler};
use crate::core::scheduler::Scheduler;
use crate::core::Params;
use crate::engine::Engine;
use crate::modules;
use crate::ui;
use crate::ui::media::AnonMedia;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Startup,
    Dashboard,
    Lab,
    Recon,
    Enumeration,
    Vulnerabilities,
    Web,
    WindowsAudit,
    LocalAnalysis,
    Modules,
    Console,
    Evidence,
    Learning,
    Reports,
    Settings,
}

impl Screen {
    pub fn label(self) -> &'static str {
        match self {
            Screen::Startup => "BOOT",
            Screen::Dashboard => "DASHBOARD",
            Screen::Lab => "LAB MANAGER",
            Screen::Recon => "RECONNAISSANCE",
            Screen::Enumeration => "ENUMERATION",
            Screen::Vulnerabilities => "VULNERABILITY ASSESSMENT",
            Screen::Web => "WEB SECURITY",
            Screen::WindowsAudit => "WINDOWS AUDIT",
            Screen::LocalAnalysis => "LOCAL ANALYSIS",
            Screen::Modules => "MODULE EXPLORER",
            Screen::Console => "OPERATIONS CONSOLE",
            Screen::Evidence => "EVIDENCE MANAGER",
            Screen::Learning => "LEARNING CENTER",
            Screen::Reports => "REPORTS",
            Screen::Settings => "SETTINGS",
        }
    }

    /// Short file-name form used by the capture harness.
    pub fn slug(self) -> &'static str {
        match self {
            Screen::Startup => "startup",
            Screen::Dashboard => "dashboard",
            Screen::Lab => "lab",
            Screen::Recon => "recon",
            Screen::Enumeration => "enumeration",
            Screen::Vulnerabilities => "vulnerabilities",
            Screen::Web => "web",
            Screen::WindowsAudit => "windows-audit",
            Screen::LocalAnalysis => "local-analysis",
            Screen::Modules => "modules",
            Screen::Console => "operations",
            Screen::Evidence => "evidence",
            Screen::Learning => "learning",
            Screen::Reports => "reports",
            Screen::Settings => "settings",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub ok: bool,
    pub at: f64,
}

pub struct LulzApp {
    pub paths: AppPaths,
    pub cfg: AppConfig,
    pub engine: Arc<Engine>,
    pub screen: Screen,
    pub startup: ui::startup::StartupState,
    pub mask: MaskRenderer,
    pub mask_mini: MaskRenderer,
    pub texture: MaskTexture,
    pub anon: AnonMedia,
    pub anim: MaskAnim,
    pub sampler: Sampler,
    pub probe: NetProbe,
    pub live: LiveStats,
    pub disks: Vec<(String, u64, u64)>,
    pub dash: ui::dashboard::DashState,
    pub explorer: ui::explorer::ExplorerState,
    pub console: ui::console::ConsoleState,
    pub settings: ui::settings::SettingsState,
    pub lab: ui::lab::LabState,
    pub evidence: ui::evidence::EvidenceState,
    pub reports: ui::reports::ReportsState,
    pub learning: ui::learning::LearningState,
    pub scheduler: Scheduler,
    pub capture: Option<Capture>,
    pub toast: Option<Toast>,
    pub clock: f64,
    pub last_frame: f64,
    pub last_sample: f64,
    pub last_disks: f64,
    pub style_key: (u32, bool, &'static str),
    pub session_start: SystemTime,
}

impl LulzApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        paths: AppPaths,
        cfg: AppConfig,
        warning: Option<String>,
        runtime: Arc<tokio::runtime::Runtime>,
        workers: usize,
        capture: Option<Capture>,
    ) -> Self {
        let paths_ready = paths.ensure();
        let logs = Arc::new(LogBus::new(cfg.log_retention));
        let registry = modules::registry();

        let mut texture = MaskTexture::new();
        texture.load(&cc.egui_ctx, cfg.mask_texture.as_deref());
        let mut anon = AnonMedia::new();
        anon.load(&cc.egui_ctx);

        let repaint: Arc<dyn Fn() + Send + Sync> = {
            let ctx = cc.egui_ctx.clone();
            Arc::new(move || ctx.request_repaint())
        };

        let store = match crate::store::Store::open(&paths.root.join("lulz.db")) {
            Ok(store) => Some(Arc::new(store)),
            Err(err) => {
                logs.push(
                    Level::Error,
                    "store",
                    format!("could not open the database: {}", err.brief()),
                );
                None
            }
        };
        let engine = Engine::with_store(
            registry.clone(),
            Arc::clone(&logs),
            cfg.clone(),
            runtime,
            Arc::clone(&repaint),
            store,
        );

        logs.push(
            Level::Info,
            "boot",
            format!("config loaded from {}", paths.config.display()),
        );
        if let Some(note) = warning.as_ref() {
            logs.push(Level::Warn, "config", note.clone());
        }
        logs.push(
            Level::Info,
            "boot",
            format!("{} modules registered", registry.len()),
        );
        logs.push(
            Level::Info,
            "boot",
            format!("async runtime ready with {workers} worker thread(s)"),
        );
        logs.push(
            Level::Info,
            "probe",
            "connectivity probe armed (20 second interval)",
        );

        let mut sampler = Sampler::new();
        let live = sampler.tick();
        let disks = sampler.disks();
        let probe = NetProbe::spawn(Duration::from_secs(20), repaint);

        let host = sysinfo::System::host_name().unwrap_or_else(|| "unknown".to_string());
        let os = sysinfo::System::name().unwrap_or_else(|| "unknown".to_string());

        let mut startup_lines = vec![
            format!("[ ok ] config: {}", paths.config.display()),
            format!("[ ok ] modules registered: {}", registry.len()),
            format!("[ ok ] async runtime: {workers} worker thread(s)"),
            format!(
                "[ ok ] host: {host} / {} {}",
                os,
                sysinfo::System::os_version().unwrap_or_default()
            ),
            format!("[ ok ] cpu: {} logical cores", live.cores),
            format!("[ ok ] memory: {}", live.mem_summary()),
            format!(
                "[ ok ] log bus: level {} / {} entries",
                cfg.log_level, cfg.log_retention
            ),
        ];
        if let Some(note) = warning.as_ref() {
            startup_lines.push(format!("[warn] {note}"));
        }
        startup_lines.push(match paths_ready {
            Ok(()) => format!("[ ok ] storage: {}", paths.reports.display()),
            Err(err) => format!("[fail] storage: {err}"),
        });
        startup_lines.push(format!(
            "[{}] identity carrier: {}",
            if texture.ready() { " ok " } else { "warn" },
            texture.status()
        ));

        let now = cc.egui_ctx.input(|input| input.time);
        let startup = ui::startup::StartupState::new(startup_lines, now);
        let mut explorer = ui::explorer::ExplorerState::new();
        explorer.selected = registry.first().map(|module| module.meta().id);
        let settings = ui::settings::SettingsState::new(&cfg);

        let accent = crate::utils::color_from_hex(&cfg.accent, Color32::from_rgb(0x8A, 0xFF, 0x80));
        let style_key = (style_hash(accent), cfg.reduced_motion, cfg.ui_mode().slug());

        // Schedules are durable but never self-starting: restore them in a
        // waiting state and let the normal frame tick decide when one is due.
        let mut scheduler = Scheduler::new();
        if let Some(store) = engine.store() {
            match store.schedules() {
                Ok(restored) => {
                    let count = restored.len();
                    scheduler.restore(restored, SystemTime::now());
                    if count > 0 {
                        logs.push(
                            Level::Info,
                            "scheduler",
                            format!("{count} saved schedule(s) restored"),
                        );
                    }
                }
                Err(err) => logs.push(
                    Level::Warn,
                    "scheduler",
                    format!("could not restore schedules: {}", err.brief()),
                ),
            }
        }

        Self {
            paths,
            cfg,
            engine,
            screen: Screen::Startup,
            startup,
            mask: MaskRenderer::new(),
            mask_mini: MaskRenderer::new(),
            texture,
            anon,
            anim: MaskAnim::new(),
            sampler,
            probe,
            live,
            disks,
            dash: ui::dashboard::DashState::new(),
            explorer,
            console: ui::console::ConsoleState::new(),
            settings,
            lab: ui::lab::LabState::new(),
            evidence: ui::evidence::EvidenceState::new(),
            reports: ui::reports::ReportsState::new(),
            learning: ui::learning::LearningState::new(),
            scheduler,
            capture,
            toast: None,
            clock: now,
            last_frame: 0.0,
            last_sample: now,
            last_disks: now,
            style_key,
            session_start: SystemTime::now(),
        }
    }

    /// Switches the presentation package immediately and persists it. The UI
    /// mode does not change engine scope or module behaviour.
    pub fn set_ui_mode(&mut self, mode: UiMode) {
        if self.cfg.ui_mode() == mode {
            return;
        }
        self.cfg.ui_mode = mode.slug().to_string();
        self.settings.draft.ui_mode = mode.slug().to_string();
        match self.cfg.save(&self.paths.config) {
            Ok(()) => {
                self.settings.status = Some((format!("ui mode set to {}", mode.label()), true));
                self.engine.logs().push(
                    Level::Info,
                    "settings",
                    format!("ui mode switched to {} and persisted", mode.label()),
                );
            }
            Err(err) => {
                let message = format!(
                    "ui mode applied for this run; could not persist: {}",
                    err.brief()
                );
                self.settings.status = Some((message.clone(), false));
                self.notify(&message, false);
            }
        }
    }

    /// Writes the current scheduler state through the store. Called after a
    /// user action and after due runs advance, never once per frame.
    pub fn persist_schedule_state(&mut self) {
        let Some(store) = self.engine.store() else {
            return;
        };
        let runs = self.scheduler.list().to_vec();
        for run in &runs {
            if let Err(err) = store.save_schedule(run) {
                self.notify(format!("could not save schedule: {}", err.brief()), false);
                return;
            }
        }
    }

    pub fn toggle_schedule(&mut self, id: u64) -> bool {
        if !self.scheduler.toggle(id) {
            return false;
        }
        self.persist_schedule_state();
        self.scheduler
            .get(id)
            .map(|run| run.enabled)
            .unwrap_or(false)
    }

    pub fn remove_schedule(&mut self, id: u64) -> bool {
        if !self.scheduler.remove(id) {
            return false;
        }
        if let Some(store) = self.engine.store() {
            if let Err(err) = store.delete_schedule(id) {
                self.notify(format!("could not delete schedule: {}", err.brief()), false);
            }
        }
        true
    }

    pub fn add_schedule(
        &mut self,
        module_id: &str,
        module_name: &str,
        params: Params,
        interval: std::time::Duration,
        max_runs: u32,
    ) -> u64 {
        let id = self.scheduler.add(
            module_id,
            module_name,
            params,
            interval,
            max_runs,
            SystemTime::now(),
        );
        self.persist_schedule_state();
        id
    }

    pub fn notify(&mut self, message: impl Into<String>, ok: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            ok,
            at: self.clock,
        });
    }

    pub fn skip_startup(&mut self) {
        self.startup.skip();
        if self.screen == Screen::Startup {
            self.screen = Screen::Dashboard;
            self.notify(
                format!(
                    "session ready — {} modules, {} active",
                    self.engine.modules().len(),
                    self.engine.active_count()
                ),
                true,
            );
        }
    }
}

fn style_hash(color: Color32) -> u32 {
    let mut hash = 0u32;
    for channel in color.to_array() {
        hash = hash.wrapping_mul(31).wrapping_add(channel as u32);
    }
    hash
}

impl eframe::App for LulzApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|input| input.time);
        self.clock = now;
        let dt = if self.last_frame > 0.0 {
            (now - self.last_frame).clamp(0.0, 0.25)
        } else {
            0.0
        };
        self.last_frame = now;

        let minimized = ctx.input(|input| input.viewport().minimized.unwrap_or(false));
        let focused = ctx.input(|input| input.focused) && !minimized;

        let accent =
            crate::utils::color_from_hex(&self.cfg.accent, Color32::from_rgb(0x8A, 0xFF, 0x80));
        let style_key = (
            style_hash(accent),
            self.cfg.reduced_motion,
            self.cfg.ui_mode().slug(),
        );
        if style_key != self.style_key {
            self.style_key = style_key;
            let palette = ui::theme::palette(accent);
            ui::theme::apply(ctx, &palette, self.cfg.reduced_motion, self.cfg.ui_mode());
        }
        let palette = ui::theme::palette(accent);

        if let Some(capture) = self.capture.as_mut() {
            if let Some(summary) = capture.step(ctx, &mut self.screen, &mut self.cfg) {
                println!("{summary}");
                std::process::exit(0);
            }
        }

        // Motion pauses while the window is not focused or is minimised.
        self.anim
            .advance(if focused { dt } else { 0.0 }, self.cfg.reduced_motion);
        self.anon.tick(
            if focused { dt as f32 } else { 0.0 },
            self.cfg.reduced_motion || !self.cfg.ui_mode().is_advanced(),
        );

        if focused && now - self.last_sample >= 0.5 {
            self.last_sample = now;
            self.live = self.sampler.tick();
            self.dash
                .push(self.live.cpu_percent, self.live.mem_fraction());
        }
        if focused && now - self.last_disks >= 5.0 {
            self.last_disks = now;
            self.disks = self.sampler.disks();
        }

        if let Some(toast) = &self.toast {
            if now - toast.at > 5.0 {
                self.toast = None;
            }
        }

        // Recurring runs are ordinary engine jobs; scope and cancellation are
        // unchanged. A run whose module is already active is skipped rather
        // than stacking duplicate work.
        let due = self.scheduler.take_due(SystemTime::now());
        if !due.is_empty() {
            let jobs = self.engine.jobs();
            for run in due {
                let busy = jobs
                    .iter()
                    .any(|job| job.module_id == run.module_id && !job.status.is_terminal());
                if busy {
                    continue;
                }
                if let Some(module) = self.engine.module(&run.module_id) {
                    self.engine.submit(module, run.params);
                }
            }
            self.persist_schedule_state();
        }

        // The capture harness holds the boot screen open for its shot.
        let holding_boot = self
            .capture
            .as_ref()
            .map(Capture::holds_startup)
            .unwrap_or(false);

        if self.screen == Screen::Startup {
            let finished = self.startup.update(now);
            // A capture should show the finished boot state, not a half-typed list.
            if holding_boot {
                self.startup.skip();
            }
            egui::CentralPanel::default()
                .frame(egui::Frame::default().fill(palette.bg))
                .show(ctx, |ui| {
                    ui::startup::draw(self, ui, &palette);
                });

            if finished {
                let elapsed = now - self.startup.started;
                let auto_after = 0.9 + self.startup.lines.len() as f64 * 0.16 + 1.0;
                let input_seen = ctx.input(|input| {
                    input.pointer.any_click() || input.key_pressed(egui::Key::Enter)
                });
                if !holding_boot && (input_seen || elapsed > auto_after) {
                    self.skip_startup();
                }
            }
        } else {
            ui::shell(self, ctx);
        }

        if self.cfg.reduced_motion || !focused {
            ctx.request_repaint_after(Duration::from_millis(750));
        } else {
            let fps = self.cfg.animation_fps.clamp(8, 60) as u64;
            ctx.request_repaint_after(Duration::from_millis(1000 / fps));
        }
    }
}
