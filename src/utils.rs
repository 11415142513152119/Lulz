use std::time::{Duration, SystemTime};

use egui::Color32;

/// Human-readable byte size with binary units.
pub fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Compact duration for uptime-style values.
pub fn fmt_duration_secs(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

pub fn fmt_duration(duration: Duration) -> String {
    let ms = duration.as_secs_f64() * 1000.0;
    if ms >= 1000.0 {
        format!("{:.2}s", ms / 1000.0)
    } else if ms >= 10.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{ms:.2} ms")
    }
}

pub fn fmt_time(time: SystemTime) -> String {
    let local: chrono::DateTime<chrono::Local> = time.into();
    local.format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn fmt_time_opt(time: Option<SystemTime>) -> String {
    time.map(fmt_time).unwrap_or_else(|| "-".to_string())
}

pub fn fmt_clock(time: SystemTime) -> String {
    let local: chrono::DateTime<chrono::Local> = time.into();
    local.format("%H:%M:%S").to_string()
}

/// Parses `#RRGGBB` or `RRGGBB`.
pub fn parse_hex_color(text: &str) -> Option<(u8, u8, u8)> {
    let raw = text.trim().trim_start_matches('#');
    if raw.len() != 6 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
    let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
    let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
    Some((r, g, b))
}

pub fn color_from_hex(text: &str, fallback: Color32) -> Color32 {
    match parse_hex_color(text) {
        Some((r, g, b)) => Color32::from_rgb(r, g, b),
        None => fallback,
    }
}

/// Stable FNV-1a hash used for deterministic animation variation.
pub fn hash_str(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Cheap deterministic pseudo-random value from a seed.
pub fn hash_rand(seed: u64) -> f32 {
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    (x as f64 / u64::MAX as f64) as f32
}

pub fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// Minimal RFC 4180 escaping for CSV output.
pub fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Collapses volatile tokens so similar log lines group together.
pub fn normalize_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len().min(120));
    let mut last_was_space = false;
    let mut digits = 0;
    for ch in line.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
            continue;
        }
        if digits > 0 {
            out.push('#');
            digits = 0;
            last_was_space = false;
        }
        if ch.is_whitespace() {
            if !last_was_space && !out.is_empty() {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }
        out.push(ch);
        last_was_space = false;
        if out.chars().count() >= 110 {
            break;
        }
    }
    if digits > 0 {
        out.push('#');
    }
    out.trim().to_string()
}

/// First printable line of a banner read, if the data looks like text.
pub fn banner_line(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let printable = bytes
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .count();
    if (printable as f32 / bytes.len() as f32) < 0.75 {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let line = text
        .split(['\r', '\n'])
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    Some(truncate(line, 96))
}

/// Best-effort printable preview of a binary prefix.
pub fn ascii_preview(bytes: &[u8], limit: usize) -> String {
    bytes
        .iter()
        .take(limit)
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Shannon entropy (bits per byte) from a byte histogram.
pub fn entropy(histogram: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let mut entropy = 0.0;
    for count in histogram.iter() {
        if *count == 0 {
            continue;
        }
        let p = *count as f64 / total as f64;
        entropy -= p * p.log2();
    }
    entropy.max(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes_and_durations() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_duration_secs(90), "1m 30s");
        assert_eq!(fmt_duration_secs(90061), "1d 1h 1m");
    }

    #[test]
    fn parses_colors_strictly() {
        assert_eq!(parse_hex_color("#8AFF80"), Some((0x8A, 0xFF, 0x80)));
        assert_eq!(parse_hex_color("zzzzzz"), None);
        assert_eq!(parse_hex_color("#12345"), None);
    }

    #[test]
    fn normalizes_log_lines() {
        let a = normalize_log_line("GET /api/v1/users/12345 200 15ms");
        let b = normalize_log_line("GET /api/v1/users/999 200 2ms");
        assert_eq!(a, b);
        assert!(a.contains('#'));
    }

    #[test]
    fn escapes_csv_fields() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn entropy_of_uniform_data_is_high() {
        let mut histogram = [0u64; 256];
        for slot in histogram.iter_mut() {
            *slot = 1;
        }
        let value = entropy(&histogram, 256);
        assert!((value - 8.0).abs() < 1e-9);
        assert_eq!(entropy(&[0u64; 256], 0), 0.0);
    }
}
