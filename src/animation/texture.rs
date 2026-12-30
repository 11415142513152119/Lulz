//! Optional photographic base layer for the identity carrier.
//!
//! A mask photograph can be supplied as the base texture. Its luminance is
//! sampled into the same grid the procedural field uses, so the ASCII glyphs
//! follow the supplied artwork instead of the analytic model. The image is
//! optional by design: when nothing loads, the procedural mask stays in charge
//! and the application works exactly as before.

use std::path::{Path, PathBuf};

use egui::TextureHandle;

/// Sampling resolution of the luminance grid (small and cheap to sample).
const GRID_W: usize = 96;
const GRID_H: usize = 96;
/// Longest edge kept for the drawn base layer.
const MAX_EDGE: u32 = 512;
/// Bundled mask, used when no file can be found next to the binary.
const EMBEDDED: &[u8] = include_bytes!("../../assets/mask.png");

pub struct MaskTexture {
    source: Option<PathBuf>,
    luma: Option<Vec<f32>>,
    handle: Option<TextureHandle>,
    status: String,
    generation: u64,
}

impl MaskTexture {
    pub fn new() -> Self {
        Self {
            source: None,
            luma: None,
            handle: None,
            status: "procedural field (no image loaded)".to_string(),
            generation: 1,
        }
    }

    /// One-line description shown in settings and on the startup screen.
    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn source(&self) -> Option<&Path> {
        self.source.as_deref()
    }

    pub fn ready(&self) -> bool {
        self.luma.is_some()
    }

    /// Bumped on every successful load so cached glyph grids rebuild.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn handle(&self) -> Option<&TextureHandle> {
        self.handle.as_ref()
    }

    /// Bilinear luminance in `0..=1` for mask-space coordinates (`u` in
    /// `-1..=1`, `v` in `0..=1`). Returns `0.0` when nothing is loaded.
    pub fn sample(&self, u: f32, v: f32) -> f32 {
        let Some(luma) = self.luma.as_ref() else {
            return 0.0;
        };
        let x = ((u * 0.5 + 0.5).clamp(0.0, 1.0)) * (GRID_W - 1) as f32;
        let y = v.clamp(0.0, 1.0) * (GRID_H - 1) as f32;
        let x0 = x.floor() as usize;
        let y0 = y.floor() as usize;
        let x1 = (x0 + 1).min(GRID_W - 1);
        let y1 = (y0 + 1).min(GRID_H - 1);
        let fx = x - x0 as f32;
        let fy = y - y0 as f32;
        let a = luma[y0 * GRID_W + x0];
        let b = luma[y0 * GRID_W + x1];
        let c = luma[y1 * GRID_W + x0];
        let d = luma[y1 * GRID_W + x1];
        (a * (1.0 - fx) + b * fx) * (1.0 - fy) + (c * (1.0 - fx) + d * fx) * fy
    }

    /// Tries the configured path, then `LULZ_MASK_TEXTURE`, then bundled assets.
    pub fn load(&mut self, ctx: &egui::Context, configured: Option<&str>) {
        for path in candidates(configured) {
            match self.load_one(ctx, &path) {
                Ok(()) => {
                    self.generation = self.generation.wrapping_add(1);
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string());
                    self.status = format!("{name} · texture ready");
                    self.source = Some(path);
                    return;
                }
                Err(_) => continue,
            }
        }

        // The shipped binary carries its own copy, so the identity always has a
        // base layer even when the assets directory is not beside the executable.
        match image::load_from_memory(EMBEDDED) {
            Ok(decoded) => match self.install(ctx, decoded) {
                Ok(()) => {
                    self.generation = self.generation.wrapping_add(1);
                    self.status = "mask.png · embedded texture".to_string();
                }
                Err(_) => self.status = "procedural field · no usable image".to_string(),
            },
            Err(_) => self.status = "procedural field · no usable image".to_string(),
        }
    }

    /// Re-reads the same source (used after the settings path changes).
    pub fn reload(&mut self, ctx: &egui::Context, configured: Option<&str>) {
        self.luma = None;
        self.handle = None;
        self.source = None;
        self.load(ctx, configured);
    }

    fn load_one(&mut self, ctx: &egui::Context, path: &Path) -> Result<(), String> {
        // Decode from the bytes: the format is sniffed from the file content,
        // so a JPEG saved as `mask.png` still loads.
        let bytes = std::fs::read(path).map_err(|err| format!("could not read ({err})"))?;
        let decoded =
            image::load_from_memory(&bytes).map_err(|err| format!("could not decode ({err})"))?;
        self.install(ctx, decoded)
    }

    /// Resamples a decoded image into the glyph grid and uploads the base layer.
    fn install(&mut self, ctx: &egui::Context, decoded: image::DynamicImage) -> Result<(), String> {
        // The glyph block is square, so crop to the largest centred square first.
        // Resizing a wide or tall photograph straight to the grid would stretch it;
        // a centre crop preserves the subject and keeps the mask proportions honest.
        let decoded = square_center(decoded);
        let gray = decoded.to_luma8();
        let small = image::imageops::resize(
            &gray,
            GRID_W as u32,
            GRID_H as u32,
            image::imageops::FilterType::Triangle,
        );
        let peak = small
            .pixels()
            .map(|pixel| pixel.0[0])
            .max()
            .unwrap_or(0)
            .max(1) as f32;
        let mut luma = Vec::with_capacity(GRID_W * GRID_H);
        for pixel in small.pixels() {
            // Normalise against the brightest pixel so dark artwork still reads,
            // then lift the mid-tones: the mask must stay a solid silhouette.
            let value = (pixel.0[0] as f32 / peak).clamp(0.0, 1.0);
            luma.push(value.powf(0.72));
        }
        if luma.iter().all(|value| *value < 0.04) {
            return Err("image is completely dark".to_string());
        }

        let edge = decoded.width().max(decoded.height()).max(1);
        let scale = (MAX_EDGE as f32 / edge as f32).min(1.0);
        let width = ((decoded.width() as f32 * scale).round() as u32).max(1);
        let height = ((decoded.height() as f32 * scale).round() as u32).max(1);
        let mut rgba = image::imageops::resize(
            &decoded.to_rgba8(),
            width,
            height,
            image::imageops::FilterType::Triangle,
        );
        // Make the dark backdrop transparent so the drawn layer has no rectangular
        // edge against the card. Bright face pixels stay visible behind the glyphs.
        let peak = rgba
            .pixels()
            .map(|pixel| pixel.0[0].max(pixel.0[1]).max(pixel.0[2]))
            .max()
            .unwrap_or(1)
            .max(1) as f32;
        for (index, pixel) in rgba.pixels_mut().enumerate() {
            let x = (index % width as usize) as f32 / width.max(1) as f32;
            let y = (index / width as usize) as f32 / height.max(1) as f32;
            let edge = x.min(1.0 - x).min(y).min(1.0 - y) / 0.12;
            let alpha = feathered_alpha(pixel.0[0], pixel.0[1], pixel.0[2], peak) as f32;
            pixel.0[3] = (alpha * edge.clamp(0.0, 1.0)).round() as u8;
        }
        let color = egui::ColorImage::from_rgba_unmultiplied(
            [width as usize, height as usize],
            rgba.as_raw(),
        );
        let handle = ctx.load_texture(
            format!("lulz-mask-base-{}", self.generation.wrapping_add(1)),
            color,
            egui::TextureOptions::LINEAR,
        );

        self.luma = Some(luma);
        self.handle = Some(handle);
        Ok(())
    }
}

/// Crops a decoded image to its largest centred square, leaving square inputs
/// untouched. The mask renderer maps this square into its square glyph block.
fn square_center(decoded: image::DynamicImage) -> image::DynamicImage {
    let (width, height) = (decoded.width(), decoded.height());
    if width == height || width == 0 || height == 0 {
        return decoded;
    }
    let side = width.min(height);
    let x = (width - side) / 2;
    let y = (height - side) / 2;
    decoded.crop_imm(x, y, side, side)
}

/// Alpha follows brightness: dark backdrop becomes transparent, the lit face
/// remains faintly visible. The curve keeps mid-tones from disappearing.
fn feathered_alpha(red: u8, green: u8, blue: u8, peak: f32) -> u8 {
    let luma = 0.2126 * red as f32 + 0.7152 * green as f32 + 0.0722 * blue as f32;
    ((luma / peak).clamp(0.0, 1.0).powf(0.55) * 255.0).round() as u8
}

impl Default for MaskTexture {
    fn default() -> Self {
        Self::new()
    }
}

/// Every path worth trying, in order, without duplicates.
fn candidates(configured: Option<&str>) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut push = |path: PathBuf| {
        if !paths.contains(&path) {
            paths.push(path);
        }
    };

    if let Some(raw) = configured.map(str::trim).filter(|value| !value.is_empty()) {
        push(PathBuf::from(raw));
    }
    if let Some(raw) = std::env::var_os("LULZ_MASK_TEXTURE") {
        push(PathBuf::from(raw));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push(dir.join("assets").join("mask.png"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        push(cwd.join("assets").join("mask.png"));
        push(cwd.join("LULZ").join("assets").join("mask.png"));
    }

    paths.retain(|path| path.is_file());
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texture_with_luma() -> MaskTexture {
        let mut texture = MaskTexture::new();
        let mut luma = vec![0.0f32; GRID_W * GRID_H];
        for row in 0..GRID_H {
            for column in 0..GRID_W {
                // left half dark, right half bright
                luma[row * GRID_W + column] = if column < GRID_W / 2 { 0.0 } else { 1.0 };
            }
        }
        texture.luma = Some(luma);
        texture
    }

    #[test]
    fn center_crop_keeps_a_square_subject_and_removes_side_bars() {
        let image = image::DynamicImage::ImageRgba8(image::RgbaImage::from_fn(8, 4, |x, _| {
            if (2..6).contains(&x) {
                image::Rgba([220, 220, 220, 255])
            } else {
                image::Rgba([0, 0, 0, 255])
            }
        }));
        let cropped = square_center(image);
        assert_eq!((cropped.width(), cropped.height()), (4, 4));
        assert_eq!(cropped.to_rgba8().get_pixel(0, 0).0, [220, 220, 220, 255]);
    }

    #[test]
    fn samples_follow_the_artwork_and_stay_bounded() {
        let texture = texture_with_luma();
        assert!(texture.ready());
        assert_eq!(texture.sample(-0.9, 0.5), 0.0);
        assert!((texture.sample(0.9, 0.5) - 1.0).abs() < 1e-6);
        for step in 0..40 {
            let u = -1.0 + step as f32 / 20.0;
            let value = texture.sample(u, 0.5);
            assert!((0.0..=1.0).contains(&value), "sample out of range: {value}");
        }
    }

    #[test]
    fn feathering_removes_the_dark_backdrop() {
        assert_eq!(feathered_alpha(0, 0, 0, 255.0), 0);
        assert!(feathered_alpha(255, 255, 255, 255.0) >= 254);
        assert!(feathered_alpha(100, 100, 100, 255.0) > 100);
    }

    #[test]
    fn empty_texture_is_transparent_to_the_field() {
        let texture = MaskTexture::new();
        assert!(!texture.ready());
        assert_eq!(texture.sample(0.2, 0.4), 0.0);
        assert!(texture.generation() >= 1);
    }

    #[test]
    fn missing_candidates_are_filtered_out() {
        let paths = candidates(Some("this/path/does/not/exist.png"));
        assert!(paths.iter().all(|path| path.is_file()));
    }
}
