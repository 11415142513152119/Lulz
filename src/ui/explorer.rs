use std::collections::BTreeMap;
use std::sync::Arc;

use egui::{vec2, Color32, RichText};

use crate::app::LulzApp;
use crate::core::Params;
use crate::modules::{Category, ModuleMeta, ParamKind};
use crate::store::PresetRow;
use crate::ui::theme::{self, Palette};
use crate::ui::widgets;
use crate::utils::truncate;

pub struct ExplorerState {
    pub search: String,
    pub category: Option<Category>,
    pub selected: Option<&'static str>,
    /// Per-module form values, keyed by module id then parameter key.
    pub forms: BTreeMap<&'static str, BTreeMap<&'static str, String>>,
    pub presets: Vec<PresetRow>,
    pub presets_for: Option<&'static str>,
    pub preset_name: String,
    pub interval_minutes: u32,
    pub max_runs: u32,
}

impl ExplorerState {
    pub fn new() -> Self {
        Self {
            search: String::new(),
            category: None,
            selected: None,
            forms: BTreeMap::new(),
            presets: Vec::new(),
            presets_for: None,
            preset_name: String::new(),
            interval_minutes: 15,
            max_runs: 0,
        }
    }

    pub fn ensure_form(
        &mut self,
        meta: &'static ModuleMeta,
    ) -> &mut BTreeMap<&'static str, String> {
        let form = self.forms.entry(meta.id).or_default();
        for spec in meta.params {
            form.entry(spec.key)
                .or_insert_with(|| spec.default.to_string());
        }
        form
    }
}

impl Default for ExplorerState {
    fn default() -> Self {
        Self::new()
    }
}

fn collect_params(
    meta: &ModuleMeta,
    form: &BTreeMap<&'static str, String>,
) -> std::result::Result<Params, String> {
    let mut params = Params::new();
    for spec in meta.params {
        let raw = form.get(spec.key).cloned().unwrap_or_default();
        if matches!(spec.kind, ParamKind::Number) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.parse::<f64>().is_err() {
                return Err(format!("`{}` must be numeric", spec.label));
            }
        }
        params.set(spec.key, raw);
    }
    Ok(params)
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    let engine = Arc::clone(&app.engine);
    let modules = engine.modules().to_vec();
    let jobs = engine.jobs();

    let mut search = app.explorer.search.clone();
    let mut category = app.explorer.category;
    let mut selected = app.explorer.selected;

    if selected.is_none() {
        selected = modules.first().map(|module| module.meta().id);
    }

    let store = engine.store();
    let mut preset_message: Option<String> = None;
    if let (Some(store), Some(id)) = (store.as_ref(), selected) {
        if app.explorer.presets_for != Some(id) {
            match store.presets(id) {
                Ok(rows) => app.explorer.presets = rows,
                Err(err) => preset_message = Some(err.brief()),
            }
            app.explorer.presets_for = Some(id);
        }
    }
    let presets = app.explorer.presets.clone();
    let mut preset_name = app.explorer.preset_name.clone();
    let mut preset_apply: Option<PresetRow> = None;
    let mut preset_save: Option<Params> = None;
    let mut preset_delete: Option<String> = None;
    let mut repeat_params: Option<Params> = None;
    let mut interval_minutes = app.explorer.interval_minutes;
    let mut max_runs = app.explorer.max_runs;
    let mut schedule_request: Option<Params> = None;
    let schedules = app.scheduler.list().to_vec();
    let mut toggle_schedule: Option<u64> = None;
    let mut remove_schedule: Option<u64> = None;
    let mut launch: Option<(Arc<dyn crate::modules::Module>, Params)> = None;
    let mut problem: Option<String> = None;
    let mut cancel_job: Option<u64> = None;

    ui.horizontal_top(|ui| {
        let list_width = 372.0f32.min(ui.available_width() * 0.46);
        let mut chosen: Option<&'static str> = selected;

        ui.allocate_ui_with_layout(
            vec2(list_width, ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.label(
                    RichText::new("MODULE EXPLORER")
                        .size(9.5)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut search)
                        .hint_text("search modules")
                        .desired_width(ui.available_width()),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if widgets::button(
                        ui,
                        "all",
                        if category.is_none() {
                            palette.accent
                        } else {
                            palette.dim
                        },
                    ) {
                        category = None;
                    }
                    for value in Category::ALL {
                        let color = if category == Some(value) {
                            palette.accent
                        } else {
                            palette.dim
                        };
                        if widgets::button(ui, value.label(), color) {
                            category = Some(value);
                        }
                    }
                });
                ui.add_space(6.0);

                let query = search.trim().to_ascii_lowercase();
                let mut visible = 0usize;
                egui::ScrollArea::vertical()
                    .id_salt("explorer-list")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for module in modules.iter() {
                            let meta = module.meta();
                            if category
                                .map(|value| value != meta.category)
                                .unwrap_or(false)
                            {
                                continue;
                            }
                            if !query.is_empty()
                                && !meta.name.to_ascii_lowercase().contains(&query)
                                && !meta.id.to_ascii_lowercase().contains(&query)
                                && !meta.summary.to_ascii_lowercase().contains(&query)
                            {
                                continue;
                            }
                            visible += 1;
                            let active = chosen == Some(meta.id);
                            if widgets::list_row(ui, palette, meta.id, meta.name, active) {
                                chosen = Some(meta.id);
                            }
                        }
                        if visible == 0 {
                            ui.label(
                                RichText::new("no modules match the filter")
                                    .size(11.0)
                                    .color(palette.dim)
                                    .monospace(),
                            );
                        }
                    });
            },
        );

        ui.separator();

        let detail = modules
            .iter()
            .find(|module| Some(module.meta().id) == chosen)
            .cloned();

        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), ui.available_height()),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                let Some(module) = detail else {
                    ui.label(
                        RichText::new("select a module")
                            .size(12.0)
                            .color(palette.dim)
                            .monospace(),
                    );
                    return;
                };
                let meta = module.meta();

                ui.label(
                    RichText::new(meta.name)
                        .size(17.0)
                        .color(palette.accent)
                        .monospace(),
                );
                ui.horizontal_wrapped(|ui| {
                    widgets::chip(ui, meta.category.label(), palette.dim);
                    widgets::chip(ui, meta.id, palette.dim);
                    let finished = jobs.iter().filter(|job| job.module_id == meta.id).count();
                    widgets::chip(ui, &format!("{finished} run(s)"), palette.dim);
                    widgets::chip(ui, "READY", palette.accent);
                });
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(meta.summary)
                            .size(11.5)
                            .color(palette.text)
                            .monospace(),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);

                if !presets.is_empty() {
                    widgets::section(ui, palette, "saved presets");
                    ui.horizontal_wrapped(|ui| {
                        for preset in presets.iter().take(6) {
                            if widgets::button(
                                ui,
                                &format!(
                                    "{} · {}",
                                    truncate(&preset.name, 18),
                                    truncate(&preset.created_at, 10)
                                ),
                                palette.dim,
                            ) {
                                preset_apply = Some(preset.clone());
                            }
                            if widgets::button(ui, "x", palette.faint) {
                                preset_delete = Some(preset.id.clone());
                            }
                        }
                    });
                    ui.add_space(4.0);
                }
                if !meta.params.is_empty() {
                    widgets::section(ui, palette, "configuration");
                }
                let mut form = app.explorer.ensure_form(meta).clone();
                if let Some(preset) = preset_apply.take() {
                    for spec in meta.params {
                        if Params::is_sensitive_key(spec.key) {
                            form.insert(spec.key, String::new());
                        } else if let Some(value) = preset.params.get(spec.key) {
                            form.insert(spec.key, value.to_string());
                        }
                    }
                    preset_name = preset.name.clone();
                }
                for spec in meta.params {
                    let value = form
                        .entry(spec.key)
                        .or_insert_with(|| spec.default.to_string());
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            vec2(150.0, 22.0),
                            egui::Label::new(
                                RichText::new(spec.label)
                                    .size(11.0)
                                    .color(palette.dim)
                                    .monospace(),
                            )
                            .wrap(),
                        );
                        match spec.kind {
                            ParamKind::Text | ParamKind::Number => {
                                ui.add(
                                    egui::TextEdit::singleline(value)
                                        .hint_text(spec.default)
                                        .desired_width(240.0),
                                );
                            }
                            ParamKind::Multiline => {
                                ui.add(
                                    egui::TextEdit::multiline(value)
                                        .desired_rows(3)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                            ParamKind::Bool => {
                                let mut flag = value.parse().unwrap_or(false);
                                if ui.checkbox(&mut flag, "enabled").changed() {
                                    *value = flag.to_string();
                                }
                            }
                            ParamKind::Choice(options) => {
                                let mut current = value.clone();
                                egui::ComboBox::from_id_salt(format!("{}-{}", meta.id, spec.key))
                                    .selected_text(current.clone())
                                    .show_ui(ui, |ui| {
                                        for option in options {
                                            ui.selectable_value(
                                                &mut current,
                                                (*option).to_string(),
                                                *option,
                                            );
                                        }
                                    });
                                if &current != value {
                                    *value = current;
                                }
                            }
                        }
                    });
                    if !spec.help.is_empty() {
                        ui.horizontal(|ui| {
                            ui.add_space(154.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(spec.help)
                                        .size(9.5)
                                        .color(Color32::from_rgb(0x55, 0x55, 0x55))
                                        .monospace(),
                                )
                                .wrap(),
                            );
                        });
                    }
                }
                ui.add_space(6.0);

                if !meta.params.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut preset_name)
                                .hint_text("preset name · secrets not stored")
                                .desired_width(190.0),
                        );
                        if widgets::button(ui, "save preset", palette.dim) {
                            match collect_params(meta, &form) {
                                Ok(params) => preset_save = Some(params),
                                Err(message) => problem = Some(message),
                            }
                        }
                    });
                    ui.add_space(4.0);
                }
                ui.add_space(6.0);
                widgets::section(ui, palette, "recurring run");
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("every")
                            .size(10.5)
                            .color(palette.dim)
                            .monospace(),
                    );
                    ui.add(
                        egui::DragValue::new(&mut interval_minutes)
                            .range(1..=1440)
                            .suffix(" min"),
                    );
                    ui.label(
                        RichText::new("limit")
                            .size(10.5)
                            .color(palette.dim)
                            .monospace(),
                    );
                    ui.add(egui::DragValue::new(&mut max_runs).range(0..=100));
                    ui.label(
                        RichText::new("0 = unlimited")
                            .size(9.0)
                            .color(palette.faint)
                            .monospace(),
                    );
                });
                ui.horizontal(|ui| {
                    if widgets::button(ui, "schedule", palette.dim) {
                        match collect_params(meta, &form) {
                            Ok(params) => schedule_request = Some(params),
                            Err(message) => problem = Some(message),
                        }
                    }
                    let active = app.scheduler.active_count();
                    widgets::chip(
                        ui,
                        &format!("{active} active"),
                        if active > 0 {
                            palette.accent
                        } else {
                            palette.faint
                        },
                    );
                });
                ui.label(
                    RichText::new(
                        "saved across restarts · scope, audit and cancellation apply to every run",
                    )
                    .size(9.0)
                    .color(palette.faint)
                    .monospace(),
                );

                if !schedules.is_empty() {
                    for run in schedules.iter().take(5) {
                        ui.horizontal(|ui| {
                            widgets::chip(
                                ui,
                                if run.enabled { "LIVE" } else { "PAUSED" },
                                if run.enabled {
                                    palette.accent
                                } else {
                                    palette.faint
                                },
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(truncate(&run.label(), 46))
                                        .size(9.5)
                                        .color(palette.dim)
                                        .monospace(),
                                )
                                .truncate(),
                            )
                            .on_hover_text(format!(
                                "{} · next in {}s",
                                run.module_id,
                                run.next_run
                                    .duration_since(std::time::SystemTime::now())
                                    .map(|left| left.as_secs())
                                    .unwrap_or(0)
                            ));
                            if widgets::button(
                                ui,
                                if run.enabled { "pause" } else { "resume" },
                                palette.dim,
                            ) {
                                toggle_schedule = Some(run.id);
                            }
                            if widgets::button(ui, "remove", palette.dim) {
                                remove_schedule = Some(run.id);
                            }
                        });
                    }
                }

                if widgets::button(ui, "learn about this module", palette.dim) {
                    app.learning.focus = Some(meta.id.to_string());
                    app.screen = crate::app::Screen::Learning;
                }
                if widgets::button(ui, "run module", palette.accent) {
                    let mut params = Params::new();
                    let mut invalid: Option<String> = None;
                    for spec in meta.params {
                        let raw = form.get(spec.key).cloned().unwrap_or_default();
                        if matches!(spec.kind, ParamKind::Number) {
                            let trimmed = raw.trim();
                            if !trimmed.is_empty() && trimmed.parse::<f64>().is_err() {
                                invalid = Some(format!("`{}` must be numeric", spec.label));
                            }
                        }
                        params.set(spec.key, raw);
                    }
                    match invalid {
                        Some(message) => problem = Some(message),
                        None => launch = Some((module.clone(), params)),
                    }
                }

                app.explorer.forms.insert(meta.id, form);
                ui.add_space(10.0);
                widgets::section(ui, palette, "output viewer");

                let latest = jobs
                    .iter()
                    .filter(|job| job.module_id == meta.id)
                    .max_by_key(|job| job.id)
                    .cloned();

                match latest {
                    None => {
                        ui.label(
                            RichText::new("this module has not run in this session")
                                .size(11.0)
                                .color(palette.dim)
                                .monospace(),
                        );
                    }
                    Some(job) => {
                        ui.horizontal_wrapped(|ui| {
                            widgets::chip(
                                ui,
                                job.status.label(),
                                if job.status == crate::engine::JobStatus::Done {
                                    palette.accent
                                } else if job.status == crate::engine::JobStatus::Failed {
                                    palette.danger
                                } else {
                                    palette.warn
                                },
                            );
                            widgets::chip(ui, &format!("#{}", job.id), palette.dim);
                            if !job.params.is_empty() && widgets::button(ui, "repeat", palette.dim)
                            {
                                repeat_params = Some(job.params.clone());
                            }
                            widgets::chip(
                                ui,
                                &job.duration_secs()
                                    .map(|seconds| format!("{seconds:.2}s"))
                                    .unwrap_or_else(|| "-".to_string()),
                                palette.dim,
                            );
                            if job.status == crate::engine::JobStatus::Running
                                && widgets::button(ui, "cancel", palette.warn)
                            {
                                cancel_job = Some(job.id);
                            }
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("parameters: {}", job.args))
                                    .size(10.0)
                                    .color(palette.dim)
                                    .monospace(),
                            )
                            .wrap(),
                        );
                        if let Some(error) = job.error.as_ref() {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("error: {error}"))
                                        .size(11.0)
                                        .color(palette.danger)
                                        .monospace(),
                                )
                                .wrap(),
                            );
                        }
                        for note in job.notes.iter() {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("note: {note}"))
                                        .size(10.0)
                                        .color(palette.dim)
                                        .monospace(),
                                )
                                .wrap(),
                            );
                        }

                        egui::ScrollArea::vertical()
                            .id_salt("explorer-findings")
                            .max_height(220.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for finding in job.findings.iter() {
                                    let color = theme::severity_color(palette, finding.severity);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add_sized(
                                            vec2(46.0, 16.0),
                                            egui::Label::new(
                                                RichText::new(finding.severity.label())
                                                    .size(9.5)
                                                    .color(color)
                                                    .monospace(),
                                            ),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(truncate(&finding.label, 42))
                                                    .size(10.5)
                                                    .color(palette.text)
                                                    .monospace(),
                                            )
                                            .wrap(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(truncate(&finding.value, 190))
                                                    .size(10.5)
                                                    .color(palette.dim)
                                                    .monospace(),
                                            )
                                            .wrap(),
                                        );
                                    });
                                }
                                if job.findings.is_empty() {
                                    ui.label(
                                        RichText::new("no findings")
                                            .size(10.5)
                                            .color(palette.dim)
                                            .monospace(),
                                    );
                                }
                            });

                        if job.data != serde_json::Value::Null {
                            ui.collapsing(
                                RichText::new("structured result (JSON)")
                                    .size(10.5)
                                    .color(palette.dim)
                                    .monospace(),
                                |ui| {
                                    let pretty = serde_json::to_string_pretty(&job.data)
                                        .unwrap_or_else(|_| job.data.to_string());
                                    ui.add(
                                        egui::TextEdit::multiline(&mut pretty.as_str())
                                            .desired_rows(8)
                                            .code_editor()
                                            .desired_width(f32::INFINITY),
                                    );
                                },
                            );
                        }
                    }
                }
            },
        );

        selected = chosen;
    });

    app.explorer.search = search;
    app.explorer.category = category;
    app.explorer.selected = selected;

    app.explorer.preset_name = preset_name.clone();
    if let Some(id) = toggle_schedule {
        let enabled = app.toggle_schedule(id);
        app.notify(
            if enabled {
                "schedule resumed"
            } else {
                "schedule paused"
            },
            true,
        );
    }
    if let Some(id) = remove_schedule {
        if app.remove_schedule(id) {
            app.notify("schedule removed", true);
        }
    }
    app.explorer.interval_minutes = interval_minutes;
    app.explorer.max_runs = max_runs;
    if let Some(params) = schedule_request {
        if let Some(meta) = modules
            .iter()
            .find(|module| Some(module.meta().id) == selected)
        {
            app.add_schedule(
                meta.meta().id,
                meta.meta().name,
                params,
                std::time::Duration::from_secs(u64::from(interval_minutes) * 60),
                max_runs,
            );
            app.notify(
                format!(
                    "{} scheduled every {} minute(s) · saved",
                    meta.meta().name,
                    interval_minutes
                ),
                true,
            );
        }
    }

    if let Some(params) = preset_save {
        let name = preset_name.trim().to_string();
        if name.is_empty() {
            app.notify("preset name is required", false);
        } else if let Some(store) = store.as_ref() {
            let module_id = selected.unwrap_or_default();
            match store.save_preset(&name, module_id, &params) {
                Ok(()) => {
                    app.notify(format!("preset saved — {name}"), true);
                    if let Ok(rows) = store.presets(module_id) {
                        app.explorer.presets = rows;
                        app.explorer.presets_for = Some(module_id);
                    }
                }
                Err(err) => app.notify(format!("preset · {}", err.brief()), false),
            }
        }
    }
    if let Some(id) = preset_delete {
        if let Some(store) = store.as_ref() {
            match store.delete_preset(&id) {
                Ok(true) => {
                    app.notify("preset deleted", true);
                    if let Some(module_id) = selected {
                        if let Ok(rows) = store.presets(module_id) {
                            app.explorer.presets = rows;
                            app.explorer.presets_for = Some(module_id);
                        }
                    }
                }
                Ok(false) => app.notify("preset was already removed", false),
                Err(err) => app.notify(format!("preset · {}", err.brief()), false),
            }
        }
    }
    if let Some(params) = repeat_params {
        if let Some(module) = modules
            .iter()
            .find(|module| Some(module.meta().id) == selected)
            .cloned()
        {
            if launch.is_none() {
                launch = Some((module, params));
            }
        }
    }
    if let Some(message) = preset_message {
        app.notify(message, false);
    }
    if let Some(id) = cancel_job {
        engine.cancel(id);
    }
    if let Some(message) = problem {
        app.notify(message, false);
    }
    if let Some((module, params)) = launch {
        let name = module.meta().name;
        let id = engine.submit(module, params);
        app.notify(format!("queued #{id} — {name}"), true);
    }
}
