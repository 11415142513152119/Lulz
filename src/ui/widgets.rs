use egui::{pos2, vec2, Color32, RichText, Stroke};

use crate::ui::theme::Palette;

/// A bordered panel with a small uppercase caption.
pub fn card<R>(
    ui: &mut egui::Ui,
    palette: &Palette,
    title: &str,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    egui::Frame::default()
        .fill(palette.panel)
        .stroke(Stroke::new(1.0, palette.line))
        .inner_margin(egui::Margin::same(11.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(title.to_uppercase())
                    .size(9.0)
                    .color(palette.faint)
                    .monospace(),
            );
            ui.add_space(7.0);
            add(ui)
        })
        .inner
}

pub fn section(ui: &mut egui::Ui, palette: &Palette, title: &str) {
    ui.add_space(2.0);
    ui.label(
        RichText::new(title.to_uppercase())
            .size(9.0)
            .color(palette.faint)
            .monospace(),
    );
    ui.add_space(3.0);
}

pub fn divider(ui: &mut egui::Ui, palette: &Palette) {
    ui.add_space(6.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, palette.line);
    ui.add_space(6.0);
}

/// Aligned `key   value` row; the value wraps instead of clipping.
pub fn kv(ui: &mut egui::Ui, palette: &Palette, key: &str, value: &str) {
    kv_colored(ui, palette, key, value, palette.text);
}

pub fn kv_colored(ui: &mut egui::Ui, palette: &Palette, key: &str, value: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.add(
            egui::Label::new(
                RichText::new(format!("{key:>14}"))
                    .size(10.5)
                    .color(palette.dim)
                    .monospace(),
            )
            .truncate(),
        );
        ui.add(egui::Label::new(RichText::new(value).size(10.5).color(color).monospace()).wrap());
    });
}

pub fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::default()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.42)))
        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(9.0).color(color).monospace());
        });
}

/// Flat action button with a hairline border. Returns `true` when clicked.
pub fn button(ui: &mut egui::Ui, label: &str, color: Color32) -> bool {
    let text = RichText::new(label).size(10.5).color(color).monospace();
    ui.add(
        egui::Button::new(text)
            .fill(Color32::from_rgb(0x11, 0x11, 0x14))
            .stroke(Stroke::new(1.0, color.gamma_multiply(0.42)))
            .min_size(vec2(0.0, 24.0)),
    )
    .clicked()
}

/// Full-width list row: dim technical id, readable name, selection rail.
pub fn list_row(
    ui: &mut egui::Ui,
    palette: &Palette,
    id: &str,
    name: &str,
    selected: bool,
) -> bool {
    let height = 24.0;
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), egui::Sense::click());
    let hovered = response.hovered();
    let focused = response.has_focus();
    if selected {
        ui.painter().rect_filled(rect, 0.0, palette.panel_high);
        ui.painter().rect_filled(
            egui::Rect::from_min_size(rect.min, vec2(2.0, rect.height())),
            0.0,
            palette.brand,
        );
    } else if hovered {
        ui.painter()
            .rect_filled(rect, 0.0, Color32::from_rgb(0x0F, 0x0F, 0x12));
    }
    if focused {
        ui.painter()
            .rect_stroke(rect, 0.0, Stroke::new(1.0, palette.accent));
    }
    let painter = ui.painter();
    painter.text(
        pos2(rect.left() + 10.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        crate::utils::truncate(id, 26),
        egui::FontId::monospace(9.5),
        if selected { palette.dim } else { palette.faint },
    );
    painter.text(
        pos2(rect.left() + 176.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        crate::utils::truncate(name, 30),
        egui::FontId::monospace(10.5),
        if selected || hovered {
            palette.text
        } else {
            palette.dim
        },
    );
    response.clicked()
        || (focused
            && ui.input(|input| {
                input.key_pressed(egui::Key::Enter) || input.key_pressed(egui::Key::Space)
            }))
}

/// Character sparkline for a bounded series, with a current-value suffix.
pub fn sparkline(values: &[f32], width: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() {
        return String::new();
    }
    let start = values.len().saturating_sub(width.max(4));
    let window = &values[start..];
    let peak = window.iter().cloned().fold(0.0f32, f32::max).max(0.0001);
    window
        .iter()
        .map(|value| {
            let normalised = (value / peak).clamp(0.0, 1.0);
            let index =
                ((normalised * (BARS.len() - 1) as f32).round() as usize).min(BARS.len() - 1);
            BARS[index]
        })
        .collect()
}

/// Thin proportional bar drawn from text glyphs, so it stays in the aesthetic.
pub fn bar(fraction: f32, width: usize) -> String {
    let fraction = fraction.clamp(0.0, 1.0);
    let filled = (fraction * width as f32).round() as usize;
    let mut text = String::with_capacity(width + 2);
    text.push('[');
    for index in 0..width {
        text.push(if index < filled { '#' } else { '.' });
    }
    text.push(']');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparkline_tracks_peak() {
        let line = sparkline(&[0.0, 1.0, 2.0, 4.0], 4);
        assert_eq!(line.chars().count(), 4);
        assert!(line.ends_with('█'));
    }

    #[test]
    fn bar_is_bounded() {
        assert_eq!(bar(0.0, 4), "[....]");
        assert_eq!(bar(1.0, 4), "[####]");
        assert_eq!(bar(2.0, 4), "[####]");
    }
}
