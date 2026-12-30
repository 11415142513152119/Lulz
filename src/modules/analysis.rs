//! Analysis modules: file fingerprinting/entropy and log pattern analysis.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};

use async_trait::async_trait;
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::core::{Error, Params, Result};
use crate::engine::{CancelToken, ModuleContext};
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::{ascii_preview, entropy, fmt_bytes, normalize_log_line, truncate};

static FILE_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "path",
        label: "File path",
        kind: ParamKind::Text,
        default: "",
        help: "Absolute or relative path to the file that is hashed and profiled.",
    },
    ParamSpec {
        key: "strings",
        label: "Extract strings",
        kind: ParamKind::Bool,
        default: "true",
        help: "Collect the first few printable runs (at most eight).",
    },
];

/// Hard ceiling for a single file-analysis job. The hash is all-or-nothing, so a
/// file above this budget is rejected rather than silently fingerprinted in part.
const MAX_ANALYSIS_BYTES: u64 = 256 * 1024 * 1024;

static FILE_META: ModuleMeta = ModuleMeta {
    id: "analysis.file",
    name: "File fingerprint",
    category: Category::Analysis,
    summary: "Streaming SHA-256/SHA-1/MD5/BLAKE3, size, entropy, type sniffing and strings (256 MiB cap).",
    params: &FILE_PARAMS,
};

static LOG_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "path",
        label: "Log path",
        kind: ParamKind::Text,
        default: "",
        help: "Path to the log file that is analysed.",
    },
    ParamSpec {
        key: "top",
        label: "Top patterns",
        kind: ParamKind::Number,
        default: "8",
        help: "How many normalized message patterns to report (1-32).",
    },
];

static LOG_META: ModuleMeta = ModuleMeta {
    id: "analysis.logs",
    name: "Log analysis",
    category: Category::Analysis,
    summary: "Level breakdown, timestamp range and normalized repeating message patterns.",
    params: &LOG_PARAMS,
};

struct FileReport {
    size: u64,
    sha256: String,
    sha1: String,
    md5: String,
    blake3: String,
    entropy: f64,
    unique_bytes: usize,
    kind: &'static str,
    preview: String,
    strings: Vec<String>,
}

fn analyze_file(path: &str, include_strings: bool, cancel: &CancelToken) -> Result<FileReport> {
    let mut file = std::fs::File::open(path)
        .map_err(|err| Error::other(format!("could not open `{path}`: {err}")))?;
    if let Ok(metadata) = file.metadata() {
        if metadata.len() > MAX_ANALYSIS_BYTES {
            return Err(Error::bad(
                "path",
                format!(
                    "`{path}` is {} bytes; the analysis budget is {} MiB",
                    metadata.len(),
                    MAX_ANALYSIS_BYTES / (1024 * 1024)
                ),
            ));
        }
    }

    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = md5::Md5::new();
    let mut blake3 = blake3::Hasher::new();

    let mut histogram = [0u64; 256];
    let mut total = 0u64;
    let mut prefix: Vec<u8> = Vec::with_capacity(1024);
    let mut strings: Vec<String> = Vec::new();
    let mut run = String::new();
    let mut buffer = vec![0u8; 64 * 1024];

    loop {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let read = file
            .read(&mut buffer)
            .map_err(|err| Error::other(format!("read failed: {err}")))?;
        if read == 0 {
            break;
        }
        if total.saturating_add(read as u64) > MAX_ANALYSIS_BYTES {
            return Err(Error::bad(
                "path",
                "file grew past the 256 MiB analysis budget while it was being read",
            ));
        }
        let chunk = &buffer[..read];
        sha256.update(chunk);
        sha1.update(chunk);
        md5.update(chunk);
        blake3.update(chunk);
        for byte in chunk {
            histogram[*byte as usize] += 1;
            if prefix.len() < 1024 {
                prefix.push(*byte);
            }
        }
        if include_strings && strings.len() < 8 {
            for byte in chunk {
                if byte.is_ascii_graphic() || *byte == b' ' {
                    if run.chars().count() < 96 {
                        run.push(*byte as char);
                    }
                } else {
                    if run.chars().count() >= 6 {
                        strings.push(run.trim().to_string());
                    }
                    run.clear();
                    if strings.len() >= 8 {
                        break;
                    }
                }
            }
        }
        total = total.saturating_add(read as u64);
    }

    if include_strings && strings.len() < 8 && run.chars().count() >= 6 {
        strings.push(run.trim().to_string());
    }

    Ok(FileReport {
        size: total,
        sha256: hex::encode(sha256.finalize()),
        sha1: hex::encode(sha1.finalize()),
        md5: hex::encode(md5.finalize()),
        blake3: blake3.finalize().to_hex().to_string(),
        entropy: entropy(&histogram, total),
        unique_bytes: histogram.iter().filter(|count| **count > 0).count(),
        kind: sniff_kind(&prefix),
        preview: ascii_preview(&prefix, 64),
        strings,
    })
}

fn sniff_kind(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x7fELF") {
        "ELF executable"
    } else if bytes.starts_with(b"MZ") {
        "PE/DOS executable"
    } else if bytes.starts_with(b"%PDF") {
        "PDF document"
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "PNG image"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG image"
    } else if bytes.starts_with(b"PK\x03\x04") {
        "ZIP archive"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "GIF image"
    } else if bytes.starts_with(&[0x1F, 0x8B]) {
        "gzip archive"
    } else if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        "7z archive"
    } else if bytes.starts_with(b"Rar!\x1A\x07") {
        "RAR archive"
    } else if bytes.starts_with(b"SQLite format 3") {
        "SQLite database"
    } else {
        let printable = bytes
            .iter()
            .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            .count();
        if !bytes.is_empty() && printable * 100 / bytes.len() > 90 {
            "text"
        } else {
            "unrecognized binary"
        }
    }
}

pub struct FileAnalysis;

#[async_trait]
impl Module for FileAnalysis {
    fn meta(&self) -> &'static ModuleMeta {
        &FILE_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let path = params.str("path")?.to_string();
        let include_strings = params.bool_or("strings", true);

        let metadata = std::fs::metadata(&path)
            .map_err(|err| Error::other(format!("could not stat `{path}`: {err}")))?;
        if !metadata.is_file() {
            return Err(Error::bad("path", "path is not a regular file"));
        }

        ctx.info(format!("hashing {path} ({})", fmt_bytes(metadata.len())));
        let cancel = ctx.cancel_token();
        let report =
            tokio::task::spawn_blocking(move || analyze_file(&path, include_strings, &cancel))
                .await
                .map_err(|err| Error::other(format!("hash task failed: {err}")))??;

        let mut out = ModuleOutput::new();
        out.push(Finding::info("size", fmt_bytes(report.size)));
        out.push(Finding::info("type", report.kind));
        out.push(Finding::info("sha256", report.sha256.clone()));
        out.push(Finding::info("sha1", report.sha1.clone()));
        out.push(Finding::info("md5", report.md5.clone()));
        out.push(Finding::info("blake3", report.blake3.clone()));
        out.push(Finding::info(
            "entropy",
            format!(
                "{:.2} bits/byte ({} distinct byte values)",
                report.entropy, report.unique_bytes
            ),
        ));
        if report.entropy > 7.5 && report.size > 1024 {
            out.push(Finding::warn(
                "entropy",
                "close to uniform: payload may be compressed, encrypted or packed",
            ));
        }
        out.push(Finding::info("preview", report.preview.clone()));
        for text in report.strings.iter() {
            out.push(Finding::info("string", truncate(text, 90)));
        }

        out.note("md5 and sha1 are reported for compatibility; prefer sha256/blake3 for decisions");
        Ok(out.with_data(json!({
            "size": report.size,
            "type": report.kind,
            "hashes": {
                "sha256": report.sha256,
                "sha1": report.sha1,
                "md5": report.md5,
                "blake3": report.blake3,
            },
            "entropy": report.entropy,
            "unique_bytes": report.unique_bytes,
            "strings": report.strings,
        })))
    }
}

struct LogReport {
    total_lines: u64,
    empty_lines: u64,
    counts: BTreeMap<&'static str, u64>,
    patterns: Vec<(String, u64)>,
    first_stamp: Option<String>,
    last_stamp: Option<String>,
}

fn detect_level(line: &str) -> &'static str {
    let upper = line.to_ascii_uppercase();
    if upper.contains("FATAL") || upper.contains("ERROR") || upper.contains("ERROR]") {
        "ERROR"
    } else if upper.contains("WARN") {
        "WARN"
    } else if upper.contains("DEBUG") {
        "DEBUG"
    } else if upper.contains("TRACE") {
        "TRACE"
    } else {
        "INFO"
    }
}

fn extract_stamp(line: &str) -> Option<String> {
    let prefix: String = line.chars().take(32).collect();
    let trimmed = prefix.trim();
    if !trimmed.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    if !trimmed.contains(':') && !trimmed.contains('-') {
        return None;
    }
    Some(truncate(trimmed, 32))
}

fn analyze_logs(path: &str, top: usize, cancel: &CancelToken) -> Result<LogReport> {
    let file = std::fs::File::open(path)
        .map_err(|err| Error::other(format!("could not open `{path}`: {err}")))?;
    let reader = BufReader::new(file);

    let mut total_lines = 0u64;
    let mut empty_lines = 0u64;
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut patterns: BTreeMap<String, u64> = BTreeMap::new();
    let mut first_stamp: Option<String> = None;
    let mut last_stamp: Option<String> = None;

    for line in reader.lines() {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let line = line.map_err(|err| Error::other(format!("read failed: {err}")))?;
        total_lines += 1;
        if total_lines > 500_000 {
            break;
        }
        if line.trim().is_empty() {
            empty_lines += 1;
            continue;
        }
        *counts.entry(detect_level(&line)).or_insert(0) += 1;
        let normalized = normalize_log_line(&line);
        if !normalized.is_empty() {
            *patterns.entry(normalized).or_insert(0) += 1;
        }
        if first_stamp.is_none() {
            first_stamp = extract_stamp(&line);
        }
        if let Some(stamp) = extract_stamp(&line) {
            last_stamp = Some(stamp);
        }
    }

    let mut patterns: Vec<(String, u64)> = patterns.into_iter().collect();
    patterns.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    patterns.truncate(top);

    Ok(LogReport {
        total_lines,
        empty_lines,
        counts,
        patterns,
        first_stamp,
        last_stamp,
    })
}

pub struct LogAnalysis;

#[async_trait]
impl Module for LogAnalysis {
    fn meta(&self) -> &'static ModuleMeta {
        &LOG_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let path = params.str("path")?.to_string();
        let top = params.u64_or("top", 8).clamp(1, 32) as usize;

        let metadata = std::fs::metadata(&path)
            .map_err(|err| Error::other(format!("could not stat `{path}`: {err}")))?;
        if !metadata.is_file() {
            return Err(Error::bad("path", "path is not a regular file"));
        }

        ctx.info(format!("analysing {path} ({})", fmt_bytes(metadata.len())));
        let cancel = ctx.cancel_token();
        let report = tokio::task::spawn_blocking(move || analyze_logs(&path, top, &cancel))
            .await
            .map_err(|err| Error::other(format!("log task failed: {err}")))??;

        let mut out = ModuleOutput::new();
        out.push(Finding::info("lines", report.total_lines.to_string()));
        out.push(Finding::info("blank lines", report.empty_lines.to_string()));
        for (level, count) in report.counts.iter() {
            let finding = match *level {
                "ERROR" if *count > 0 => Finding::warn(format!("{level} lines"), count.to_string()),
                "WARN" if *count > 0 => Finding::warn(format!("{level} lines"), count.to_string()),
                _ => Finding::info(format!("{level} lines"), count.to_string()),
            };
            out.push(finding);
        }
        match (&report.first_stamp, &report.last_stamp) {
            (Some(first), Some(last)) => {
                out.push(Finding::info(
                    "timestamp range",
                    format!("{first} → {last}"),
                ));
            }
            _ => out.push(Finding::info(
                "timestamp range",
                "no recognizable leading timestamps",
            )),
        }
        for (pattern, count) in report.patterns.iter() {
            out.push(Finding::info(
                format!("pattern x{count}"),
                truncate(pattern, 110),
            ));
        }
        if report.total_lines == 0 {
            out.push(Finding::warn("content", "the log file is empty"));
        }

        out.note("message patterns have volatile numbers collapsed to `#` for grouping");
        let patterns: Vec<serde_json::Value> = report
            .patterns
            .iter()
            .map(|(pattern, count)| json!({"pattern": pattern, "count": count}))
            .collect();
        let levels: serde_json::Value = report
            .counts
            .iter()
            .map(|(level, count)| ((*level).to_string(), json!(count)))
            .collect();

        Ok(out.with_data(json!({
            "lines": report.total_lines,
            "blank_lines": report.empty_lines,
            "levels": levels,
            "first_timestamp": report.first_stamp,
            "last_timestamp": report.last_stamp,
            "patterns": patterns,
        })))
    }
}
