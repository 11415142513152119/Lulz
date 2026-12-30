use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use image::{ImageBuffer, Rgba, RgbaImage};

const BG: Rgba<u8> = Rgba([5, 5, 6, 255]);
const SAGE: [u8; 3] = [166, 200, 160];
const RED: [u8; 3] = [212, 80, 72];
const PALE: [u8; 3] = [232, 230, 225];

fn px(img: &mut RgbaImage, x: i32, y: i32, color: [u8; 3], alpha: f32) {
    if x < 0 || y < 0 || x as u32 >= img.width() || y as u32 >= img.height() {
        return;
    }
    let a = alpha.clamp(0.0, 1.0);
    let base = img.get_pixel(x as u32, y as u32).0;
    let mix =
        |index: usize| (base[index] as f32 * (1.0 - a) + color[index] as f32 * a).round() as u8;
    img.put_pixel(x as u32, y as u32, Rgba([mix(0), mix(1), mix(2), 255]));
}

fn grid(img: &mut RgbaImage, color: [u8; 3], step: i32, alpha: f32) {
    for y in (0..img.height() as i32).step_by(step as usize) {
        for x in 0..img.width() as i32 {
            px(img, x, y, color, alpha);
        }
    }
    for x in (0..img.width() as i32).step_by(step as usize) {
        for y in 0..img.height() as i32 {
            px(img, x, y, color, alpha);
        }
    }
}

fn ring(img: &mut RgbaImage, cx: f32, cy: f32, radius: f32, color: [u8; 3], alpha: f32) {
    let samples = (radius * 8.0) as i32;
    for i in 0..samples {
        let theta = i as f32 / samples as f32 * std::f32::consts::TAU;
        let x = cx + radius * theta.cos();
        let y = cy + radius * theta.sin();
        for dy in -1..=1 {
            for dx in -1..=1 {
                px(
                    img,
                    x.round() as i32 + dx,
                    y.round() as i32 + dy,
                    color,
                    alpha,
                );
            }
        }
    }
}

fn bars(img: &mut RgbaImage, seed: u32, color: [u8; 3], alpha: f32) {
    let mut state = seed | 1;
    let mut rnd = || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };
    let count = (img.height() as f32 * 0.06) as i32;
    for _ in 0..count {
        let y = (rnd() % img.height()) as i32;
        let h = 1 + (rnd() % 3) as i32;
        let x0 = (rnd() % img.width()) as i32;
        let w = 20 + (rnd() % (img.width() / 2)) as i32;
        for dy in 0..h {
            for dx in 0..w {
                px(img, x0 + dx, y + dy, color, alpha);
            }
        }
    }
}

fn composite_mask(
    dst: &mut RgbaImage,
    mask: &RgbaImage,
    ox: i32,
    oy: i32,
    scale: f32,
    tint: [u8; 3],
) {
    let target_w = (mask.width() as f32 * scale).max(1.0) as u32;
    let target_h = (mask.height() as f32 * scale).max(1.0) as u32;
    let resized = image::imageops::resize(
        mask,
        target_w,
        target_h,
        image::imageops::FilterType::Triangle,
    );
    for (x, y, p) in resized.enumerate_pixels() {
        let luma = p.0[0] as f32 / 255.0;
        if luma < 0.03 {
            continue;
        }
        let color = [
            (tint[0] as f32 * luma + PALE[0] as f32 * 0.10) as u8,
            (tint[1] as f32 * luma + PALE[1] as f32 * 0.10) as u8,
            (tint[2] as f32 * luma + PALE[2] as f32 * 0.10) as u8,
        ];
        px(
            dst,
            ox + x as i32,
            oy + y as i32,
            color,
            luma.clamp(0.0, 0.95),
        );
    }
}

fn base(width: u32, height: u32) -> RgbaImage {
    ImageBuffer::from_pixel(width, height, BG)
}

fn still(path: &Path, mask: &RgbaImage) {
    let mut img = base(720, 720);
    for y in 0..720 {
        for x in 0..720 {
            let dx = (x as f32 - 360.0) / 360.0;
            let dy = (y as f32 - 360.0) / 360.0;
            let d = (dx * dx + dy * dy).sqrt();
            if d < 0.9 {
                px(&mut img, x, y, [18, 6, 8], 0.22);
            }
        }
    }
    grid(&mut img, [66, 22, 24], 36, 0.18);
    ring(&mut img, 360.0, 360.0, 300.0, [138, 48, 44], 0.55);
    ring(&mut img, 360.0, 360.0, 286.0, [52, 38, 38], 0.6);
    composite_mask(&mut img, mask, 70, 80, 1.20, RED);
    composite_mask(&mut img, mask, 82, 74, 1.20, SAGE);
    bars(&mut img, 0xA11CE, RED, 0.60);
    for y in (0..720).step_by(3) {
        for x in 0..720 {
            px(&mut img, x, y, [0, 0, 0], 0.22);
        }
    }
    img.save(path).unwrap();
}

fn wide(path: &Path, mask: &RgbaImage) {
    let mut img = base(960, 360);
    grid(&mut img, [54, 20, 22], 30, 0.16);
    composite_mask(&mut img, mask, 30, 22, 0.80, SAGE);
    composite_mask(&mut img, mask, 610, 48, 0.66, RED);
    for (i, alpha) in [0.55f32, 0.34, 0.18].iter().enumerate() {
        let x = 420 + i as i32 * 28;
        for y in 0..360 {
            for dx in 0..2 {
                px(&mut img, x + dx, y, RED, *alpha);
            }
        }
    }
    bars(&mut img, 0x1337, RED, 0.45);
    for x in (0..960).step_by(8) {
        px(&mut img, x, 350, RED, 0.40);
    }
    img.save(path).unwrap();
}

fn gif(path: &Path, mask: &RgbaImage) {
    let file = File::create(path).unwrap();
    let mut encoder = image::codecs::gif::GifEncoder::new_with_speed(file, 10);
    for frame_index in 0..18u32 {
        let mut img = base(480, 270);
        grid(&mut img, [48, 20, 22], 24, 0.14);
        let phase = frame_index as f32 * 0.35;
        let ox = 156 + (phase.sin() * 8.0) as i32;
        let oy = 49 + (phase.cos() * 4.0) as i32;
        composite_mask(&mut img, mask, ox - 3, oy + 2, 0.68, RED);
        composite_mask(
            &mut img,
            mask,
            ox,
            oy,
            0.68,
            if frame_index % 5 == 0 { RED } else { SAGE },
        );
        bars(
            &mut img,
            0xDEAD + frame_index * 97,
            RED,
            0.42 + (frame_index % 3) as f32 * 0.08,
        );
        let scan = ((frame_index as f32 / 18.0) * 270.0) as i32;
        for y in (scan - 8).max(0)..(scan + 8).min(270) {
            let alpha = 0.22 - (y - scan).abs() as f32 / 80.0;
            for x in 0..480 {
                px(&mut img, x, y, SAGE, alpha.clamp(0.0, 1.0));
            }
        }
        if frame_index % 6 == 0 {
            for y in 0..270 {
                for x in 0..480 {
                    px(&mut img, x, y, [0, 0, 0], 0.28);
                }
            }
        }
        let delay = image::Delay::from_numer_denom_ms(90, 1);
        let frame = image::Frame::from_parts(img, 0, 0, delay);
        encoder.encode_frame(frame).unwrap();
    }
}

fn video(path: &Path, mask: &RgbaImage) {
    let mut file = File::create(path).unwrap();
    file.write_all(b"LULZVID1").unwrap();
    let count: u32 = 24;
    file.write_all(&count.to_le_bytes()).unwrap();
    for frame_index in 0..count {
        let mut img = base(320, 180);
        grid(&mut img, [44, 18, 20], 20, 0.12);
        let phase = frame_index as f32 * 0.42;
        let ox = 107 + (phase.sin() * 5.0) as i32;
        let oy = 32 + (phase.cos() * 3.0) as i32;
        composite_mask(&mut img, mask, ox - 2, oy + 1, 0.44, RED);
        composite_mask(
            &mut img,
            mask,
            ox,
            oy,
            0.44,
            if frame_index % 4 == 0 { RED } else { SAGE },
        );
        bars(&mut img, 0xBEEF + frame_index * 131, RED, 0.34);
        let scan_y = ((frame_index as f32 / count as f32) * 180.0) as i32;
        for y in (scan_y - 5).max(0)..(scan_y + 5).min(180) {
            let alpha = 0.28 - (y - scan_y).abs() as f32 / 22.0;
            for x in 0..320 {
                px(&mut img, x, y, SAGE, alpha.clamp(0.0, 1.0));
            }
        }
        if frame_index % 8 == 7 {
            for y in 0..180 {
                for x in 0..320 {
                    px(&mut img, x, y, [0, 0, 0], 0.35);
                }
            }
        }
        let mut jpeg = Vec::new();
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 72);
        encoder.encode_image(&img).unwrap();
        file.write_all(&(jpeg.len() as u32).to_le_bytes()).unwrap();
        file.write_all(&jpeg).unwrap();
    }
}

fn main() {
    let out = Path::new("assets/anon");
    fs::create_dir_all(out).unwrap();
    let bytes = fs::read("assets/mask.png").unwrap();
    let source = image::load_from_memory(&bytes).unwrap().to_rgba8();
    let mask = image::imageops::resize(&source, 420, 420, image::imageops::FilterType::Triangle);
    still(&out.join("sigil.png"), &mask);
    wide(&out.join("banner.png"), &mask);
    gif(&out.join("signal.gif"), &mask);
    video(&out.join("reel.mjpeg"), &mask);
    println!("wrote anon assets to {}", out.display());
}
