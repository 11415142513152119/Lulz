//! Procedural ASCII mask: the identity carrier of LULZ?.
//!
//! The silhouette is generated from a small analytic shape model (rounded skull,
//! tapered chin, eye sockets with rims, brows, moustache curls, nose and mouth),
//! sampled once into a character grid, then animated with a scanline, sparse
//! data-stream glyphs, deterministic flicker and an optional horizontal glitch.
//! Nothing here touches the network or the filesystem.

use std::sync::Arc;

use egui::{pos2, vec2, Color32, Galley, Rect, Stroke};

use crate::animation::texture::MaskTexture;
use crate::ui::theme::Palette;
use crate::utils::{hash_rand, hash_str};

const RAMP: [char; 10] = [' ', '.', ':', '-', '=', '+', '*', '#', '%', '@'];
const DATA: [char; 22] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', '$', '#', '%',
    '&', '+', '/',
];

/// Clock and motion state for the mask, independent of the renderer.
#[derive(Clone, Debug)]
pub struct MaskAnim {
    pub time: f64,
    pub reduced: bool,
}

impl MaskAnim {
    pub fn new() -> Self {
        Self {
            time: 0.0,
            reduced: false,
        }
    }

    pub fn advance(&mut self, dt: f64, reduced: bool) {
        self.reduced = reduced;
        if dt > 0.0 {
            self.time += dt.clamp(0.0, 0.25);
        }
    }

    /// Character refresh bucket (~12 Hz) so glyphs change without per-frame churn.
    pub fn bucket(&self) -> u64 {
        if self.reduced {
            0
        } else {
            (self.time * 12.0) as u64
        }
    }
}

impl Default for MaskAnim {
    fn default() -> Self {
        Self::new()
    }
}

/// Rounded skull and tapered chin half-width as a function of vertical position.
pub fn half_width(v: f32) -> f32 {
    let v = v.clamp(0.0, 1.0);
    if v < 0.34 {
        let t = v / 0.34;
        let shaped = (t * std::f32::consts::FRAC_PI_2).sin().powf(0.55);
        0.98 * shaped
    } else {
        let t = (v - 0.34) / 0.66;
        if t >= 0.9999 {
            return 0.0;
        }
        (0.98 * (1.0 - t.powf(1.7))).max(0.0)
    }
}

/// Analytic mask field: `(density, rim)` in `0..=1`.
pub fn mask_field(u: f32, v: f32) -> (f32, f32) {
    let width = half_width(v);
    if width <= 0.0 {
        return (0.0, 0.0);
    }
    let inside = width - u.abs();
    if inside <= 0.0 {
        return (0.0, 0.0);
    }

    let mut density = (inside / 0.26).min(1.0);
    let mut rim = (1.0 - inside / 0.11).max(0.0);

    for side in [-1.0f32, 1.0f32] {
        // Eye sockets: dark eggs with a bright rim.
        let ex = (u - side * 0.38) / 0.235;
        let ey = (v - 0.405) / 0.105;
        let distance = (ex * ex + ey * ey).sqrt();
        if distance < 1.0 {
            density *= 0.10 + 0.06 * distance;
            rim = rim.max(0.35 * distance);
        } else if distance < 1.30 {
            density = (density + 0.55).min(1.0);
            rim = rim.max(0.85);
        }

        // Brow arcs above the sockets.
        let bx = (u - side * 0.38) / 0.31;
        if bx.abs() <= 1.0 {
            let by = 0.298 - 0.078 * (1.0 - bx * bx);
            let distance = (v - by).abs();
            if distance < 0.018 {
                density = density.max(0.95 - distance * 14.0);
                rim = rim.max(0.75);
            }
        }

        // Moustache strokes: two curls sweeping outwards from under the nose.
        let mut nearest = f32::MAX;
        for step in 0..=24 {
            let t = step as f32 / 24.0;
            let mx = side * (0.06 + 0.46 * t);
            let my = 0.735 + 0.062 * t * t - 0.052 * (1.0 - (2.0 * t - 1.0).abs());
            let distance = ((u - mx).powi(2) + ((v - my) * 1.9).powi(2)).sqrt();
            nearest = nearest.min(distance);
        }
        if nearest < 0.033 {
            density = density.max(0.86);
            rim = rim.max(0.55);
        }
    }

    // Nose ridge.
    if (0.40..0.66).contains(&v) {
        let t = ((v - 0.40) / 0.26).clamp(0.0, 1.0);
        let half = 0.055 * t + 0.012;
        if u.abs() < half {
            density *= 0.35;
        }
    }

    // Mouth line, gently curved.
    if (0.80..=0.85).contains(&v) && u.abs() < 0.20 {
        let curve = 0.828 + 0.018 * (u / 0.20).abs();
        if (v - curve).abs() < 0.011 {
            density *= 0.28;
        }
    }

    (density.clamp(0.0, 1.0), rim.clamp(0.0, 1.0))
}

struct Grid {
    columns: usize,
    rows: usize,
    density: Vec<f32>,
    rim: Vec<f32>,
}

impl Grid {
    fn build(columns: usize, rows: usize) -> Self {
        let mut density = vec![0.0f32; columns * rows];
        let mut rim = vec![0.0f32; columns * rows];
        for row in 0..rows {
            let v = (row as f32 + 0.5) / rows as f32;
            for column in 0..columns {
                // The analytic model is authored in a wide coordinate space;
                // on a square glyph block it must be narrowed or the silhouette
                // reads as a heart rather than a face.
                let u = (((column as f32 + 0.5) / columns as f32) * 2.0 - 1.0) * 1.30;
                let (d, r) = mask_field(u, v);
                density[row * columns + column] = d;
                rim[row * columns + column] = r;
            }
        }
        Self {
            columns,
            rows,
            density,
            rim,
        }
    }
}

struct Cache {
    bucket: u64,
    generation: u64,
    rows: usize,
    width: f32,
    height: f32,
    main: Arc<Galley>,
    glow: Arc<Galley>,
}

/// Per-surface mask renderer. Create one per visual location so sizes do not
/// thrash the layout cache.
pub struct MaskRenderer {
    grid: Option<Grid>,
    cache: Option<Cache>,
}

#[derive(Clone, Copy, Debug)]
pub struct MaskOptions {
    pub scanlines: bool,
    pub noise: bool,
    pub glitch: bool,
    /// Prefer the supplied base texture over the analytic shape model.
    pub texture: bool,
    pub caption: Option<&'static str>,
}

impl Default for MaskOptions {
    fn default() -> Self {
        Self {
            scanlines: true,
            noise: true,
            glitch: true,
            texture: true,
            caption: None,
        }
    }
}

impl MaskRenderer {
    pub fn new() -> Self {
        Self {
            grid: None,
            cache: None,
        }
    }

    pub fn draw(
        &mut self,
        ui: &mut egui::Ui,
        rect: Rect,
        palette: &Palette,
        anim: &MaskAnim,
        options: MaskOptions,
        texture: Option<&MaskTexture>,
    ) {
        if rect.width() < 56.0 || rect.height() < 40.0 {
            return;
        }

        // The source artwork is square and a monospace cell is taller than it is
        // wide, so the row count drives the geometry: columns/rows must equal
        // cell height/width (1.18 / 0.6) for the mask to keep its proportions.
        // At sidebar size the grid is deliberately coarser: halving the rows
        // trades detail for glyphs large enough to read as a silhouette instead
        // of a bright, dense blob.
        let Some(layout) = mask_layout(rect.width(), rect.height()) else {
            return;
        };
        let compact = layout.compact;
        let rows = layout.rows;
        let columns = layout.columns;
        let font_size = layout.font_size;
        let height = layout.height;
        let width = layout.width;

        if self
            .grid
            .as_ref()
            .map(|grid| grid.rows != rows || grid.columns != columns)
            .unwrap_or(true)
        {
            self.grid = Some(Grid::build(columns, rows));
            self.cache = None;
        }
        let Some(grid) = self.grid.as_ref() else {
            return;
        };

        let bucket = anim.bucket();
        // A texture that is enabled but has not loaded leaves the field procedural.
        let photo = texture.filter(|texture| options.texture && texture.ready());
        let generation = photo.map(|texture| texture.generation()).unwrap_or(0);
        let needs_rebuild = self
            .cache
            .as_ref()
            .map(|cache| {
                cache.bucket != bucket
                    || cache.generation != generation
                    || cache.rows != rows
                    || (cache.width - width).abs() > 0.5
                    || (cache.height - height).abs() > 0.5
            })
            .unwrap_or(true);

        if needs_rebuild {
            let (text, glow_text) = build_text(grid, bucket, anim, photo, compact);
            let font = egui::FontId::monospace(font_size);
            let painter = ui.painter();
            let main = painter.layout_no_wrap(text, font.clone(), palette.accent);
            let glow = painter.layout_no_wrap(glow_text, font, palette.accent.gamma_multiply(0.22));
            self.cache = Some(Cache {
                bucket,
                generation,
                rows,
                width,
                height,
                main,
                glow,
            });
        }
        let Some(cache) = self.cache.as_ref() else {
            return;
        };

        let origin = pos2(
            rect.left() + ((rect.width() - cache.width) * 0.5).max(0.0),
            rect.top() + ((rect.height() - cache.height) * 0.5).max(0.0),
        );

        let painter = ui.painter();
        let reduced = anim.reduced;
        // Everything visual is confined to the glyph block, not the whole card.
        let mask_rect = Rect::from_min_size(origin, vec2(cache.width, cache.height));

        // Optional base texture layer: the supplied mask photograph, dimmed
        // behind the glyphs so the animation reads as part of the artwork.
        if let Some(texture) = photo {
            if let Some(handle) = texture.handle() {
                painter.image(
                    handle.id(),
                    mask_rect,
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    Color32::from_rgba_unmultiplied(
                        palette.accent.r(),
                        palette.accent.g(),
                        palette.accent.b(),
                        58,
                    ),
                );
            }
        }

        if !reduced && !compact {
            for (dx, dy) in [(-1.4f32, 0.0f32), (1.4, 0.0), (0.0, -1.4), (0.0, 1.4)] {
                painter.galley(
                    pos2(origin.x + dx, origin.y + dy),
                    Arc::clone(&cache.glow),
                    palette.accent,
                );
            }
        }

        // The rail keeps the artwork but dims the ink so it reads as an emblem
        // instead of a bright blob against the near-black rail.
        let ink = if compact { palette.dim } else { palette.accent };
        painter.galley(origin, Arc::clone(&cache.main), ink);

        // Occasional clipped horizontal glitch band.
        if options.glitch && !reduced && (anim.time * 0.37).fract() < 0.055 {
            let band_y = mask_rect.top()
                + (hash_rand(hash_str("glitch-band") ^ anim.time as u64) * mask_rect.height())
                    .clamp(0.0, 1.0)
                    * mask_rect.height();
            let band = Rect::from_min_max(
                pos2(mask_rect.left(), band_y),
                pos2(mask_rect.right(), (band_y + 7.0).min(mask_rect.bottom())),
            );
            let clipped = painter.with_clip_rect(band.intersect(mask_rect));
            clipped.galley(
                pos2(origin.x + 3.0, origin.y),
                Arc::clone(&cache.main),
                palette.accent,
            );
        }

        // Scanline: a moving band plus a fine rule.
        if options.scanlines && !reduced {
            let phase = (anim.time * 0.19).fract() as f32;
            let y = mask_rect.top() + phase * mask_rect.height();
            let band = Rect::from_min_max(
                pos2(mask_rect.left(), y - 9.0),
                pos2(mask_rect.right(), y + 9.0),
            );
            painter.rect_filled(
                band.intersect(mask_rect),
                0.0,
                palette.accent.gamma_multiply(0.045),
            );
            painter.line_segment(
                [pos2(mask_rect.left(), y), pos2(mask_rect.right(), y)],
                Stroke::new(1.0, palette.accent.gamma_multiply(0.28)),
            );
        }

        // CRT noise.
        if options.noise && !reduced {
            let count =
                ((mask_rect.width() * mask_rect.height()) / 4200.0).clamp(8.0, 64.0) as usize;
            for index in 0..count {
                let seed = (index as u64).wrapping_mul(0x9e37_79b9) ^ (anim.time * 8.0) as u64;
                let x = mask_rect.left() + hash_rand(seed) * mask_rect.width();
                let y = mask_rect.top() + hash_rand(seed ^ 0x51ed_2701) * mask_rect.height();
                painter.rect_filled(
                    Rect::from_min_size(pos2(x, y), vec2(1.0, 1.0)),
                    0.0,
                    Color32::from_rgba_unmultiplied(
                        palette.accent.r(),
                        palette.accent.g(),
                        palette.accent.b(),
                        40,
                    ),
                );
            }
        }

        if let Some(caption) = options.caption {
            painter.text(
                pos2(rect.left() + 4.0, rect.bottom() - 11.0),
                egui::Align2::LEFT_CENTER,
                caption,
                egui::FontId::monospace(9.0),
                palette.dim,
            );
        }
    }
}

impl Default for MaskRenderer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug)]
struct MaskLayout {
    rows: usize,
    columns: usize,
    font_size: f32,
    width: f32,
    height: f32,
    compact: bool,
}

fn mask_layout(width: f32, height: f32) -> Option<MaskLayout> {
    if width < 56.0 || height < 40.0 {
        return None;
    }
    let compact = width < 160.0 || height < 120.0;
    let rows = if compact {
        ((height / 7.8).round() as usize).clamp(9, 12)
    } else {
        ((height / 7.0).round() as usize).clamp(12, 34)
    };
    let columns = if compact {
        ((rows as f32 * (1.18 / 0.6)).round() as usize).clamp(18, 30)
    } else {
        ((rows as f32 * (1.18 / 0.6)).round() as usize).clamp(18, 110)
    };
    let font_size = (height / (rows as f32 * 1.18))
        .min(width / (columns as f32 * 0.6))
        .clamp(if compact { 4.0 } else { 2.5 }, 18.0);
    Some(MaskLayout {
        rows,
        columns,
        font_size,
        width: columns as f32 * font_size * 0.6,
        height: rows as f32 * font_size * 1.18,
        compact,
    })
}

fn build_text(
    grid: &Grid,
    bucket: u64,
    anim: &MaskAnim,
    texture: Option<&MaskTexture>,
    compact: bool,
) -> (String, String) {
    let seed = if anim.reduced {
        0x1234_5678
    } else {
        hash_str("lulz-mask") ^ bucket.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    };
    let mut text = String::with_capacity(grid.columns * (grid.rows + 1));
    let mut glow = String::with_capacity(grid.columns * (grid.rows + 1));

    for row in 0..grid.rows {
        for column in 0..grid.columns {
            let index = row * grid.columns + column;
            let mut density = grid.density[index];
            let mut rim = grid.rim[index];

            // When a base texture is loaded the glyphs follow the artwork:
            // the analytic field only softens edges, so the supplied mask is
            // recognisably what the animation draws.
            if let Some(texture) = texture {
                let u = ((column as f32 + 0.5) / grid.columns as f32) * 2.0 - 1.0;
                let v = (row as f32 + 0.5) / grid.rows as f32;
                let photo = texture.sample(u, v);
                density = (photo * 0.94 + density * 0.06).clamp(0.0, 1.0);
                rim = 0.0;
            }
            let noise = hash_rand(seed ^ (index as u64).wrapping_mul(0x2545_f491_4f6c_dd1d));
            if compact {
                // A small grid cannot resolve scanline noise or data glyphs. Stretch
                // the mid-tones and quantise the field so the face reads as glyphs
                // rather than as a smooth, bright halftone blob.
                density = ((density - 0.06) / 0.88).clamp(0.0, 1.0);
                density = (density * 5.0).round() / 5.0;
                rim = 0.0;
            }

            let character = if density <= if compact { 0.07 } else { 0.02 } {
                ' '
            } else if compact {
                let position = (density * (RAMP.len() - 1) as f32).round() as usize;
                RAMP[position.min(RAMP.len() - 1)]
            } else if rim > 0.62 && noise > 0.90 {
                DATA[(hash_str(&format!("{index}-{bucket}")) % DATA.len() as u64) as usize]
            } else if rim > 0.45 {
                if noise > 0.55 {
                    '#'
                } else {
                    '%'
                }
            } else {
                let mut position = (density * (RAMP.len() - 1) as f32).round() as usize;
                if noise > 0.972 && density > 0.12 {
                    DATA[(hash_str(&format!("d{index}-{bucket}")) % DATA.len() as u64) as usize]
                } else {
                    if noise < 0.05 {
                        position = position.saturating_sub(1);
                    }
                    RAMP[position.min(RAMP.len() - 1)]
                }
            };

            text.push(character);
            glow.push(if character == ' ' || (texture.is_some() && rim < 0.30) {
                ' '
            } else {
                '▒'
            });
        }
        text.push('\n');
        glow.push('\n');
    }

    (text, glow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silhouette_is_wider_above_than_at_the_chin() {
        assert!(half_width(0.45) > half_width(0.9));
        assert!(half_width(0.999) < 0.05);
        assert_eq!(half_width(1.0), 0.0);
    }

    #[test]
    fn field_is_empty_outside_the_face_and_dense_inside() {
        assert_eq!(mask_field(1.6, 0.5), (0.0, 0.0));
        assert_eq!(mask_field(0.0, 1.0), (0.0, 0.0));
        let (density, _) = mask_field(0.0, 0.5);
        assert!(density > 0.25, "cheek should be solid: {density}");
    }

    #[test]
    fn eye_sockets_are_darker_than_their_rim() {
        let (socket, _) = mask_field(0.38, 0.405);
        let (rim, rim_strength) = mask_field(0.38, 0.29 + 0.014);
        assert!(socket < 0.25, "socket density: {socket}");
        assert!(rim_strength > 0.4 || rim > socket);
    }

    #[test]
    fn sidebar_layout_is_coarser_than_the_main_mask() {
        let mini = mask_layout(192.0, 96.0).expect("sidebar layout");
        let main = mask_layout(640.0, 360.0).expect("main layout");
        assert!(mini.compact);
        assert!(!main.compact);
        assert!(mini.rows < main.rows);
        assert!(mini.font_size >= 4.0, "font too small: {}", mini.font_size);
        assert!(mask_layout(40.0, 20.0).is_none());
    }

    #[test]
    fn grid_generation_is_bounded() {
        let grid = Grid::build(40, 20);
        assert_eq!(grid.density.len(), 800);
        assert!(grid.density.iter().all(|d| (0.0..=1.0).contains(d)));
        assert!(grid.density.iter().any(|d| *d > 0.5));
        assert!(grid.density.contains(&0.0));
    }

    #[test]
    fn mask_animation_pauses_when_reduced() {
        let mut anim = MaskAnim::new();
        anim.advance(0.1, false);
        anim.advance(0.1, false);
        assert!(anim.time > 0.15);
        assert!(anim.bucket() > 0);
        let reduced = MaskAnim {
            time: 4.0,
            reduced: true,
        };
        assert_eq!(reduced.bucket(), 0);
    }
}
