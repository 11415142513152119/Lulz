//! Local anonymous-signal media used by the two presentation modes.
//!
//! The assets are original renders derived from the bundled mask. GIF frames
//! are decoded and uploaded once at startup; playback only advances texture
//! handles, and nothing is fetched at runtime. The still and banner are used by
//! the simple shell and by the advanced signal card.

use std::io::Cursor;
use std::path::Path;

use egui::{pos2, vec2, Align2, Color32, FontId, Rect, TextureHandle, Ui};

use crate::ui::theme::Palette;

const SIGNAL_GIF: &[u8] = include_bytes!("../../assets/anon/signal.gif");
const SIGIL_PNG: &[u8] = include_bytes!("../../assets/anon/sigil.png");
const BANNER_PNG: &[u8] = include_bytes!("../../assets/anon/banner.png");
const REEL_VIDEO: &[u8] = include_bytes!("../../assets/anon/reel.mjpeg");
const MAX_FRAMES: usize = 48;
const MAX_EDGE: u32 = 640;

struct Picture {
    texture: TextureHandle,
    size: [usize; 2],
}

pub struct AnonMedia {
    frames: Vec<Picture>,
    delays: Vec<f32>,
    index: usize,
    elapsed: f32,
    still: Option<Picture>,
    banner: Option<Picture>,
    video_frames: Vec<Picture>,
    video_delays: Vec<f32>,
    video_index: usize,
    video_elapsed: f32,
    video_status: String,
    status: String,
}

impl AnonMedia {
    pub fn new() -> Self {
        Self {
            frames: Vec::new(),
            delays: Vec::new(),
            index: 0,
            elapsed: 0.0,
            still: None,
            banner: None,
            video_frames: Vec::new(),
            video_delays: Vec::new(),
            video_index: 0,
            video_elapsed: 0.0,
            video_status: "reel unavailable".to_string(),
            status: "signal unavailable".to_string(),
        }
    }

    pub fn load(&mut self, ctx: &egui::Context) {
        let gif = read_asset("signal.gif", SIGNAL_GIF);
        let still = read_asset("sigil.png", SIGIL_PNG);
        let banner = read_asset("banner.png", BANNER_PNG);
        let reel = read_asset("reel.mjpeg", REEL_VIDEO);

        match decode_gif(&gif).and_then(|(images, delays)| upload_frames(ctx, images, delays)) {
            Ok((frames, delays)) => {
                self.status = format!("signal.gif · {} frame loop · local only", frames.len());
                self.frames = frames;
                self.delays = delays;
                self.index = 0;
                self.elapsed = 0.0;
            }
            Err(err) => {
                self.status = format!("signal.gif · could not decode ({err})");
                self.frames.clear();
                self.delays.clear();
            }
        }

        match decode_video(&reel).and_then(|images| upload_video_frames(ctx, images)) {
            Ok((frames, delays)) => {
                self.video_status = format!(
                    "reel.mjpeg · {} frame silent reel · local only",
                    frames.len()
                );
                self.video_frames = frames;
                self.video_delays = delays;
                self.video_index = 0;
                self.video_elapsed = 0.0;
            }
            Err(err) => {
                self.video_status = format!("reel.mjpeg · could not decode ({err})");
                self.video_frames.clear();
                self.video_delays.clear();
            }
        }

        self.still = decode_picture(&still)
            .and_then(|image| upload_picture(ctx, image))
            .ok();
        self.banner = decode_picture(&banner)
            .and_then(|image| upload_picture(ctx, image))
            .ok();
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn video_status(&self) -> &str {
        &self.video_status
    }

    pub fn tick(&mut self, dt: f32, reduced_motion: bool) {
        let dt = dt.clamp(0.0, 0.25);
        if reduced_motion {
            self.index = 0;
            self.elapsed = 0.0;
            self.video_index = 0;
            self.video_elapsed = 0.0;
            return;
        }

        if self.frames.len() > 1 {
            self.elapsed += dt;
            let delay = self
                .delays
                .get(self.index)
                .copied()
                .unwrap_or(0.1)
                .max(0.02);
            while self.elapsed >= delay {
                self.elapsed -= delay;
                self.index = (self.index + 1) % self.frames.len();
            }
        }

        if self.video_frames.len() > 1 {
            self.video_elapsed += dt;
            let delay = self
                .video_delays
                .get(self.video_index)
                .copied()
                .unwrap_or(0.09)
                .max(0.02);
            while self.video_elapsed >= delay {
                self.video_elapsed -= delay;
                self.video_index = (self.video_index + 1) % self.video_frames.len();
            }
        }
    }

    fn current(&self) -> Option<&Picture> {
        if self.frames.is_empty() {
            self.still.as_ref()
        } else {
            self.frames.get(self.index).or_else(|| self.frames.first())
        }
    }

    /// Wide, cover-cropped signal panel for the advanced dashboard.
    pub fn draw_signal(&self, ui: &mut Ui, rect: Rect, palette: &Palette) {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::from_rgb(0x06, 0x06, 0x08));

        if let Some(picture) = self.current() {
            painter.image(
                picture.texture.id(),
                rect,
                cover_uv(rect, picture.size),
                Color32::WHITE,
            );
        } else {
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "SIGNAL OFFLINE",
                FontId::monospace(10.0),
                palette.danger,
            );
        }

        // A restrained CRT overlay: it reads as signal noise without hiding the
        // subject. The advanced shell is allowed this texture; Skid UI is not.
        let mut y = rect.top();
        while y < rect.bottom() {
            painter.line_segment(
                [pos2(rect.left(), y), pos2(rect.right(), y)],
                egui::Stroke::new(1.0, Color32::from_rgba_unmultiplied(0, 0, 0, 44)),
            );
            y += 3.0;
        }
        let band = ((ui.input(|input| input.time) * 0.08) as f32).fract();
        let band_y = rect.top() + rect.height() * band;
        painter.rect_filled(
            Rect::from_min_size(pos2(rect.left(), band_y), vec2(rect.width(), 8.0)),
            0.0,
            Color32::from_rgba_unmultiplied(212, 80, 72, 24),
        );

        corner_brackets(&painter, rect.shrink(5.0), palette.brand);
        painter.circle_filled(
            pos2(rect.left() + 12.0, rect.top() + 12.0),
            2.5,
            palette.danger,
        );
        painter.text(
            pos2(rect.left() + 19.0, rect.top() + 8.0),
            Align2::LEFT_TOP,
            "REC // SIGIL LOOP",
            FontId::monospace(8.5),
            palette.text,
        );
        painter.text(
            pos2(rect.right() - 8.0, rect.top() + 8.0),
            Align2::RIGHT_TOP,
            format!(
                "{:02}/{:02}",
                if self.frames.is_empty() {
                    0
                } else {
                    self.index + 1
                },
                self.frames.len()
            ),
            FontId::monospace(8.5),
            palette.faint,
        );
        painter.rect_filled(
            Rect::from_min_size(
                pos2(rect.left(), rect.bottom() - 22.0),
                vec2(rect.width(), 22.0),
            ),
            0.0,
            Color32::from_rgba_unmultiplied(5, 5, 6, 190),
        );
        painter.text(
            pos2(rect.left() + 8.0, rect.bottom() - 17.0),
            Align2::LEFT_TOP,
            "ANON SIGNAL // NO NETWORK // AUTHORIZED WORKSPACE",
            FontId::monospace(8.0),
            palette.dim,
        );
    }

    /// Wide still used as the Skid UI hero.
    pub fn draw_banner(&self, ui: &mut Ui, rect: Rect, palette: &Palette) {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::from_rgb(0x07, 0x07, 0x09));
        if let Some(picture) = self.banner.as_ref().or(self.still.as_ref()) {
            painter.image(
                picture.texture.id(),
                rect,
                cover_uv(rect, picture.size),
                Color32::WHITE,
            );
        }
        painter.rect_filled(
            Rect::from_min_size(
                pos2(rect.left(), rect.bottom() - 44.0),
                vec2(rect.width(), 44.0),
            ),
            0.0,
            Color32::from_rgba_unmultiplied(5, 5, 6, 210),
        );
        painter.text(
            pos2(rect.left() + 16.0, rect.bottom() - 33.0),
            Align2::LEFT_TOP,
            "SKID UI // SIMPLE MODE",
            FontId::monospace(15.0),
            palette.text,
        );
        painter.text(
            pos2(rect.left() + 16.0, rect.bottom() - 16.0),
            Align2::LEFT_TOP,
            "local signal · clear workspace · operator in control",
            FontId::monospace(8.5),
            palette.faint,
        );
    }

    fn video_current(&self) -> Option<&Picture> {
        self.video_frames
            .get(self.video_index)
            .or_else(|| self.video_frames.first())
    }

    /// Silent MJPEG reel: a real local frame sequence, no audio and no codec
    /// dependency. It plays in the advanced archive; reduced motion freezes it.
    pub fn draw_video(&self, ui: &mut Ui, rect: Rect, palette: &Palette) {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::from_rgb(0x06, 0x06, 0x08));
        if let Some(picture) = self.video_current() {
            painter.image(
                picture.texture.id(),
                rect,
                cover_uv(rect, picture.size),
                Color32::WHITE,
            );
        } else {
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "REEL OFFLINE",
                FontId::monospace(10.0),
                palette.danger,
            );
        }
        corner_brackets(&painter, rect.shrink(4.0), palette.brand);
        painter.circle_filled(
            pos2(rect.left() + 11.0, rect.top() + 11.0),
            2.2,
            palette.danger,
        );
        painter.text(
            pos2(rect.left() + 18.0, rect.top() + 7.0),
            Align2::LEFT_TOP,
            "VID // MJPEG // SILENT",
            FontId::monospace(7.5),
            palette.text,
        );
        painter.text(
            pos2(rect.right() - 7.0, rect.top() + 7.0),
            Align2::RIGHT_TOP,
            format!("{:02}/{:02}", self.video_index + 1, self.video_frames.len()),
            FontId::monospace(7.5),
            palette.faint,
        );
        painter.rect_filled(
            Rect::from_min_size(
                pos2(rect.left(), rect.bottom() - 18.0),
                vec2(rect.width(), 18.0),
            ),
            0.0,
            Color32::from_rgba_unmultiplied(5, 5, 6, 190),
        );
        painter.text(
            pos2(rect.left() + 7.0, rect.bottom() - 14.0),
            Align2::LEFT_TOP,
            "LOCAL REEL // NO AUDIO // NO NETWORK",
            FontId::monospace(7.0),
            palette.faint,
        );
    }

    pub fn draw_still(&self, ui: &mut Ui, rect: Rect, palette: &Palette) {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::from_rgb(0x06, 0x06, 0x08));
        if let Some(picture) = self.still.as_ref() {
            painter.image(
                picture.texture.id(),
                rect,
                cover_uv(rect, picture.size),
                Color32::WHITE,
            );
        } else {
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "SIGIL OFFLINE",
                FontId::monospace(10.0),
                palette.faint,
            );
        }
        corner_brackets(&painter, rect.shrink(4.0), palette.accent);
        painter.text(
            pos2(rect.left() + 7.0, rect.top() + 5.0),
            Align2::LEFT_TOP,
            "IMG // SIGIL",
            FontId::monospace(7.5),
            palette.faint,
        );
    }
}

impl Default for AnonMedia {
    fn default() -> Self {
        Self::new()
    }
}

fn read_asset(name: &str, embedded: &[u8]) -> Vec<u8> {
    for root in ["assets/anon", "assets"] {
        let path = Path::new(root).join(name);
        if let Ok(bytes) = std::fs::read(&path) {
            return bytes;
        }
    }
    embedded.to_vec()
}

fn decode_gif(bytes: &[u8]) -> Result<(Vec<image::RgbaImage>, Vec<f32>), String> {
    use image::AnimationDecoder;

    let decoder =
        image::codecs::gif::GifDecoder::new(Cursor::new(bytes)).map_err(|err| err.to_string())?;
    let frames = decoder
        .into_frames()
        .collect_frames()
        .map_err(|err| err.to_string())?;
    let mut images = Vec::new();
    let mut delays = Vec::new();
    for frame in frames.into_iter().take(MAX_FRAMES) {
        let (numer, denom) = frame.delay().numer_denom_ms();
        let ms = if denom == 0 {
            100.0
        } else {
            numer as f32 / denom as f32
        };
        images.push(frame.into_buffer());
        delays.push((ms / 1000.0).clamp(0.02, 0.5));
    }
    if images.is_empty() {
        return Err("no frames".to_string());
    }
    Ok((images, delays))
}

fn decode_video(bytes: &[u8]) -> Result<Vec<image::RgbaImage>, String> {
    const MAGIC: &[u8; 8] = b"LULZVID1";
    if bytes.len() < 12 || &bytes[..8] != MAGIC {
        return Err("bad reel header".to_string());
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_FRAMES {
        return Err(format!("implausible frame count {count}"));
    }
    let mut offset = 12usize;
    let mut images = Vec::with_capacity(count);
    for index in 0..count {
        let length = bytes
            .get(offset..offset + 4)
            .ok_or_else(|| format!("frame {index} length is truncated"))?;
        let length = u32::from_le_bytes(length.try_into().unwrap()) as usize;
        offset += 4;
        let jpeg = bytes
            .get(offset..offset + length)
            .ok_or_else(|| format!("frame {index} data is truncated"))?;
        let image = image::load_from_memory(jpeg)
            .map_err(|err| format!("frame {index}: {err}"))?
            .to_rgba8();
        images.push(resize_for_ui(image));
        offset += length;
    }
    Ok(images)
}

fn upload_video_frames(
    ctx: &egui::Context,
    images: Vec<image::RgbaImage>,
) -> Result<(Vec<Picture>, Vec<f32>), String> {
    let mut frames = Vec::with_capacity(images.len());
    for (index, image) in images.into_iter().enumerate() {
        frames.push(
            upload_picture(ctx, image)
                .map_err(|err| format!("reel frame {index} could not be uploaded: {err}"))?,
        );
    }
    let count = frames.len();
    Ok((frames, vec![0.083; count]))
}

fn decode_picture(bytes: &[u8]) -> Result<image::RgbaImage, String> {
    image::load_from_memory(bytes)
        .map(|image| resize_for_ui(image.to_rgba8()))
        .map_err(|err| err.to_string())
}

fn upload_frames(
    ctx: &egui::Context,
    images: Vec<image::RgbaImage>,
    delays: Vec<f32>,
) -> Result<(Vec<Picture>, Vec<f32>), String> {
    let mut frames = Vec::with_capacity(images.len());
    for (index, image) in images.into_iter().enumerate() {
        frames.push(
            upload_picture(ctx, image)
                .map_err(|err| format!("frame {index} could not be uploaded: {err}"))?,
        );
    }
    Ok((frames, delays))
}

fn upload_picture(ctx: &egui::Context, image: image::RgbaImage) -> Result<Picture, String> {
    let size = [image.width() as usize, image.height() as usize];
    let color = egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
    let texture = ctx.load_texture(
        format!("lulz-signal-{}-{}", ctx.cumulative_pass_nr(), size[0]),
        color,
        egui::TextureOptions::LINEAR,
    );
    Ok(Picture { texture, size })
}

fn resize_for_ui(mut image: image::RgbaImage) -> image::RgbaImage {
    let edge = image.width().max(image.height());
    if edge > MAX_EDGE {
        let scale = MAX_EDGE as f32 / edge as f32;
        let width = ((image.width() as f32 * scale).round() as u32).max(1);
        let height = ((image.height() as f32 * scale).round() as u32).max(1);
        image =
            image::imageops::resize(&image, width, height, image::imageops::FilterType::Triangle);
    }
    image
}

fn cover_uv(rect: Rect, image: [usize; 2]) -> Rect {
    let image_aspect = image[0] as f32 / image[1].max(1) as f32;
    let rect_aspect = rect.width() / rect.height().max(1.0);
    if image_aspect > rect_aspect {
        let visible = rect_aspect / image_aspect;
        let offset = (1.0 - visible) * 0.5;
        Rect::from_min_max(pos2(offset, 0.0), pos2(1.0 - offset, 1.0))
    } else {
        let visible = image_aspect / rect_aspect;
        let offset = (1.0 - visible) * 0.5;
        Rect::from_min_max(pos2(0.0, offset), pos2(1.0, 1.0 - offset))
    }
}

fn corner_brackets(painter: &egui::Painter, rect: Rect, color: Color32) {
    let stroke = egui::Stroke::new(1.0, color.gamma_multiply(0.75));
    let arm = 9.0;
    for (corner, dx, dy) in [
        (rect.left_top(), 1.0, 1.0),
        (rect.right_top(), -1.0, 1.0),
        (rect.left_bottom(), 1.0, -1.0),
        (rect.right_bottom(), -1.0, -1.0),
    ] {
        painter.line_segment([corner, pos2(corner.x + arm * dx, corner.y)], stroke);
        painter.line_segment([corner, pos2(corner.x, corner.y + arm * dy)], stroke);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_signal_decodes_into_a_loop() {
        let (frames, delays) = decode_gif(SIGNAL_GIF).expect("signal gif must decode");
        assert!(
            frames.len() >= 12,
            "expected a real loop, got {}",
            frames.len()
        );
        assert_eq!(frames.len(), delays.len());
        assert!(frames.iter().all(|frame| frame.width() == 480));
        assert!(delays.iter().all(|delay| *delay > 0.0));
    }

    #[test]
    fn bundled_reel_decodes_into_a_video_sequence() {
        let frames = decode_video(REEL_VIDEO).expect("reel must decode");
        assert_eq!(frames.len(), 24);
        assert!(frames.iter().all(|frame| frame.width() == 320));
        assert!(frames.iter().all(|frame| frame.height() == 180));
        assert_ne!(frames[0].as_raw(), frames[1].as_raw(), "frames must differ");
    }

    #[test]
    fn bundled_stills_have_the_expected_shape() {
        let still = decode_picture(SIGIL_PNG).expect("still must decode");
        assert_eq!(still.width(), 640);
        assert_eq!(still.height(), 640);
        let banner = decode_picture(BANNER_PNG).expect("banner must decode");
        assert_eq!(banner.width(), 640);
        assert_eq!(banner.height(), 240);
    }

    #[test]
    fn playback_wraps_and_freezes_for_reduced_motion() {
        let frames = (0..2)
            .map(|index| Picture {
                texture: egui::Context::default().load_texture(
                    format!("test-{index}"),
                    egui::ColorImage::new([1, 1], Color32::BLACK),
                    egui::TextureOptions::NEAREST,
                ),
                size: [1, 1],
            })
            .collect();
        let mut media = AnonMedia {
            frames,
            delays: vec![0.1, 0.1],
            index: 0,
            elapsed: 0.0,
            still: None,
            banner: None,
            video_frames: Vec::new(),
            video_delays: Vec::new(),
            video_index: 0,
            video_elapsed: 0.0,
            video_status: String::new(),
            status: String::new(),
        };
        for _ in 0..30 {
            media.tick(0.05, false);
        }
        assert_eq!(media.index, 1);
        media.tick(1.0, true);
        assert_eq!(media.index, 0);
    }
}
