use egui::{vec2, Color32, RichText};

use crate::animation::mask::MaskOptions;
use crate::app::LulzApp;
use crate::ui::theme::Palette;
use crate::ui::widgets;

/// Startup screen state. Lines are produced from checks that actually ran.
pub struct StartupState {
    pub lines: Vec<String>,
    pub started: f64,
    pub revealed: usize,
    pub done: bool,
}

impl StartupState {
    pub fn new(lines: Vec<String>, now: f64) -> Self {
        Self {
            lines,
            started: now,
            revealed: 0,
            done: false,
        }
    }

    /// Reveals lines over time; returns `true` once the sequence finished.
    pub fn update(&mut self, now: f64) -> bool {
        let elapsed = now - self.started;
        let wanted = ((elapsed / 0.12).floor() as usize).min(self.lines.len());
        self.revealed = wanted;
        if elapsed > 0.5 + self.lines.len() as f64 * 0.12 {
            self.done = true;
        }
        self.done
    }

    pub fn skip(&mut self) {
        self.revealed = self.lines.len();
        self.done = true;
    }
}

pub fn draw(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    let height = ui.available_height();
    let width = ui.available_width();

    egui::ScrollArea::vertical()
        .id_salt("lulz-boot")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((height * 0.08).max(12.0));

                ui.label(
                    RichText::new("LULZ?")
                        .size(40.0)
                        .color(palette.brand)
                        .monospace(),
                );
                ui.label(
                    RichText::new("cybersecurity operations platform")
                        .size(11.0)
                        .color(palette.dim)
                        .monospace(),
                );
                ui.add_space(14.0);

                let mask_width = (width - 80.0).clamp(240.0, 560.0);
                let (rect, _) =
                    ui.allocate_exact_size(vec2(mask_width, 220.0), egui::Sense::hover());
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

                ui.add_space(12.0);

                let revealed = app.startup.revealed.min(app.startup.lines.len());
                for index in 0..revealed {
                    let line = &app.startup.lines[index];
                    let color = if line.contains("[fail]") {
                        palette.danger
                    } else if line.contains("[warn") {
                        palette.warn
                    } else {
                        palette.dim
                    };
                    ui.label(RichText::new(line).size(10.5).color(color).monospace());
                }

                ui.add_space(12.0);
                if app.startup.done {
                    ui.label(
                        RichText::new("press any key or click to enter")
                            .size(10.0)
                            .color(palette.dim)
                            .monospace(),
                    );
                } else {
                    ui.label(
                        RichText::new(widgets::bar(
                            (app.startup.revealed as f32) / (app.startup.lines.len().max(1) as f32),
                            28,
                        ))
                        .size(10.5)
                        .color(palette.brand)
                        .monospace(),
                    );
                }

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "native rust // v{} // no python runtime",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .size(9.0)
                    .color(Color32::from_rgb(0x44, 0x44, 0x4A))
                    .monospace(),
                );
            });
        });
}
