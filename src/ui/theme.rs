use egui::{Color32, FontId, Stroke};

use crate::core::config::UiMode;
use crate::modules::Severity;

/// The platform palette: near-black surfaces, hairline borders, a subtle sage
/// operator accent and a single red signal colour. Deliberately not a
/// green-on-black terminal theme: the green is muted and the red stays dominant.
#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub panel: Color32,
    pub panel_high: Color32,
    pub line: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub faint: Color32,
    /// Operator accent: headings, selection and enabled controls.
    pub accent: Color32,
    /// Fixed identity colour (mark, underline, mask tint).
    pub brand: Color32,
    pub warn: Color32,
    pub danger: Color32,
}

pub fn palette(accent: Color32) -> Palette {
    Palette {
        bg: Color32::from_rgb(0x05, 0x05, 0x06),
        panel: Color32::from_rgb(0x0B, 0x0B, 0x0D),
        panel_high: Color32::from_rgb(0x13, 0x13, 0x16),
        line: Color32::from_rgb(0x1E, 0x1E, 0x23),
        text: Color32::from_rgb(0xE8, 0xE6, 0xE1),
        dim: Color32::from_rgb(0x8C, 0x8C, 0x93),
        // Raised from #4C4C53 so 9-10 px captions clear WCAG AA on every surface.
        faint: Color32::from_rgb(0x7A, 0x7A, 0x84),
        accent,
        // A slightly lifted crimson keeps the brand legible on the rail and chips.
        brand: Color32::from_rgb(0xD4, 0x50, 0x48),
        warn: Color32::from_rgb(0xD9, 0xA0, 0x4A),
        danger: Color32::from_rgb(0xE0, 0x5A, 0x54),
    }
}

pub fn severity_color(palette: &Palette, severity: Severity) -> Color32 {
    match severity {
        Severity::Info => palette.dim,
        Severity::Ok => palette.accent,
        Severity::Warn => palette.warn,
        Severity::High => palette.danger,
    }
}

/// WCAG 2.x relative luminance for an sRGB colour.
#[cfg(test)]
fn relative_luminance(color: Color32) -> f32 {
    let channel = |value: u8| {
        let value = f32::from(value) / 255.0;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
}

/// WCAG 2.x contrast ratio between two opaque colours (1.0..=21.0).
#[cfg(test)]
fn contrast_ratio(foreground: Color32, background: Color32) -> f32 {
    let light = relative_luminance(foreground);
    let dark = relative_luminance(background);
    let (light, dark) = if light > dark {
        (light, dark)
    } else {
        (dark, light)
    };
    (light + 0.05) / (dark + 0.05)
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

/// Installs the palette and monospaced text styles on the context.
///
/// The two presentation modes share one palette but not one rhythm: **Skid UI**
/// is deliberately larger and calmer, while **LulzSec** keeps the dense
/// operator-console spacing and short motion timings.
pub fn apply(ctx: &egui::Context, palette: &Palette, reduced_motion: bool, mode: UiMode) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = palette.bg;
    visuals.window_fill = palette.bg;
    visuals.extreme_bg_color = Color32::from_rgb(0x0E, 0x0E, 0x11);
    visuals.faint_bg_color = palette.panel_high;
    visuals.override_text_color = Some(palette.text);
    visuals.hyperlink_color = palette.accent;
    visuals.selection.bg_fill = palette.brand.gamma_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.0, palette.text);

    visuals.widgets.noninteractive.bg_fill = palette.panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, palette.line);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, palette.text);

    visuals.widgets.inactive.bg_fill = Color32::from_rgb(0x11, 0x11, 0x14);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, palette.line);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, palette.dim);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x1A, 0x1A, 0x1E);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, palette.faint);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, palette.text);

    visuals.widgets.active.bg_fill = palette.accent.gamma_multiply(0.12);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, palette.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, palette.accent);

    visuals.window_stroke = Stroke::new(1.0, palette.line);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    match mode {
        UiMode::Skid => {
            style.spacing.item_spacing = egui::vec2(13.0, 10.0);
            style.spacing.button_padding = egui::vec2(14.0, 7.0);
            style.spacing.scroll.bar_width = 9.0;
            // The simple shell never carries procedural motion, even when the
            // saved profile still has CRT effects enabled for the advanced one.
            style.animation_time = 0.0;
            style.text_styles = [
                (egui::TextStyle::Heading, mono(20.0)),
                (egui::TextStyle::Body, mono(14.0)),
                (egui::TextStyle::Monospace, mono(13.5)),
                (egui::TextStyle::Button, mono(13.0)),
                (egui::TextStyle::Small, mono(11.5)),
            ]
            .into();
        }
        UiMode::LulzSec => {
            style.spacing.item_spacing = egui::vec2(9.0, 6.0);
            style.spacing.button_padding = egui::vec2(9.0, 4.0);
            style.spacing.scroll.bar_width = 6.0;
            style.animation_time = if reduced_motion { 0.0 } else { 0.10 };
            style.text_styles = [
                (egui::TextStyle::Heading, mono(16.0)),
                (egui::TextStyle::Body, mono(12.5)),
                (egui::TextStyle::Monospace, mono(12.0)),
                (egui::TextStyle::Button, mono(11.5)),
                (egui::TextStyle::Small, mono(10.0)),
            ]
            .into();
        }
    }
    ctx.set_style(style);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_colors_clear_wcag_aa_for_small_text() {
        let palette = palette(Color32::from_rgb(0xA6, 0xC8, 0xA0));
        for (name, foreground) in [
            ("text", palette.text),
            ("dim", palette.dim),
            ("faint", palette.faint),
            ("accent", palette.accent),
            ("brand", palette.brand),
            ("warn", palette.warn),
            ("danger", palette.danger),
        ] {
            for (surface_name, surface) in [("bg", palette.bg), ("panel", palette.panel)] {
                let ratio = contrast_ratio(foreground, surface);
                assert!(
                    ratio >= 4.5,
                    "{name} on {surface_name} is {ratio:.2}:1, below WCAG AA 4.5:1"
                );
            }
        }
    }
}
