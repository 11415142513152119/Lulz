//! Forensics modules: EXIF metadata, identifier checks and local secret
//! scanning. All three read files you point them at; none of them upload,
//! decrypt or crack anything.

use std::path::Path;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};

// ---------------------------------------------------------------------------
// EXIF / TIFF reader
// ---------------------------------------------------------------------------

/// Byte order aware reader over a TIFF block (the payload of a JPEG APP1).
struct TiffReader<'a> {
    data: &'a [u8],
    little: bool,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    tag: u16,
    kind: u16,
    count: u32,
    offset: usize,
}

impl<'a> TiffReader<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        if data.len() < 8 {
            return None;
        }
        let little = match &data[0..2] {
            b"II" => true,
            b"MM" => false,
            _ => return None,
        };
        let reader = Self { data, little };
        if reader.u16_at(2)? != 42 {
            return None;
        }
        Some(reader)
    }

    fn u16_at(&self, offset: usize) -> Option<u16> {
        let bytes = self.data.get(offset..offset + 2)?;
        Some(if self.little {
            u16::from_le_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_be_bytes([bytes[0], bytes[1]])
        })
    }

    fn u32_at(&self, offset: usize) -> Option<u32> {
        let bytes = self.data.get(offset..offset + 4)?;
        Some(if self.little {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        } else {
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        })
    }

    fn ifd(&self, offset: usize) -> Vec<Entry> {
        let mut entries = Vec::new();
        let Some(count) = self.u16_at(offset) else {
            return entries;
        };
        for index in 0..count as usize {
            let base = offset + 2 + index * 12;
            let (Some(tag), Some(kind), Some(length)) = (
                self.u16_at(base),
                self.u16_at(base + 2),
                self.u32_at(base + 4),
            ) else {
                break;
            };
            let unit = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 => 4,
                5 | 10 | 12 => 8,
                _ => 1,
            };
            let size = (unit * length as usize).clamp(0, 4_000_000);
            let offset = if size <= 4 {
                base + 8
            } else {
                match self.u32_at(base + 8) {
                    Some(value) => value as usize,
                    None => continue,
                }
            };
            if offset > self.data.len() {
                continue;
            }
            entries.push(Entry {
                tag,
                kind,
                count: length,
                offset,
            });
        }
        entries
    }

    fn ascii(&self, entry: Entry) -> Option<String> {
        if entry.kind == 2 {
            let end = (entry.offset + entry.count as usize).min(self.data.len());
            let raw = self.data.get(entry.offset..end)?;
            let text: String = raw
                .iter()
                .take_while(|byte| **byte != 0)
                .map(|byte| {
                    if byte.is_ascii_graphic() || *byte == b' ' {
                        *byte as char
                    } else {
                        ' '
                    }
                })
                .collect();
            let trimmed = text.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        } else {
            None
        }
    }

    fn numbers(&self, entry: Entry) -> Vec<f64> {
        let mut values = Vec::new();
        for index in 0..entry.count.min(8) as usize {
            match entry.kind {
                3 => {
                    if let Some(value) = self.u16_at(entry.offset + index * 2) {
                        values.push(value as f64);
                    }
                }
                4 => {
                    if let Some(value) = self.u32_at(entry.offset + index * 4) {
                        values.push(value as f64);
                    }
                }
                5 | 10 => {
                    let base = entry.offset + index * 8;
                    if let (Some(numerator), Some(denominator)) =
                        (self.u32_at(base), self.u32_at(base + 4))
                    {
                        if denominator > 0 {
                            values.push(numerator as f64 / denominator as f64);
                        }
                    }
                }
                _ => {}
            }
        }
        values
    }
}

fn tag_name(tag: u16) -> Option<&'static str> {
    Some(match tag {
        0x010E => "description",
        0x010F => "make",
        0x0110 => "model",
        0x0112 => "orientation",
        0x011A => "x resolution",
        0x011B => "y resolution",
        0x0131 => "software",
        0x0132 => "modified",
        0x829A => "exposure time",
        0x829D => "f number",
        0x8827 => "iso",
        0x9003 => "captured",
        0x920A => "focal length",
        0x9286 => "user comment",
        0x9291 => "sub-seconds",
        0xA002 => "pixel width",
        0xA003 => "pixel height",
        0x0100 => "thumbnail width",
        _ => return None,
    })
}

const TAG_EXIF_IFD: u16 = 0x8769;
const TAG_GPS_IFD: u16 = 0x8825;

/// Locates an EXIF TIFF payload and names the container it came from.
fn exif_block(data: &[u8]) -> Option<(&[u8], &'static str)> {
    if data.len() >= 8 && (&data[0..4] == b"II*\0" || &data[0..4] == b"MM\0*") {
        return Some((data, "tiff"));
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        if let Some(block) = heif_exif(data) {
            return Some((block, "heif"));
        }
        return None;
    }
    if data.len() >= 8 && data.starts_with(b"\x89PNG\r\n\x1a\n") {
        let mut offset = 8usize;
        while offset + 12 <= data.len() {
            let length = u32::from_be_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]) as usize;
            let kind = &data[offset + 4..offset + 8];
            let start = offset + 8;
            let end = start.checked_add(length)?;
            if end + 4 > data.len() {
                break;
            }
            if kind == b"eXIf" {
                let block = &data[start..end];
                if block.len() >= 8 {
                    return Some((block, "png"));
                }
                return None;
            }
            offset = end + 4;
        }
        return None;
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let mut offset = 12usize;
        while offset + 8 <= data.len() {
            let length = u32::from_le_bytes([
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ]) as usize;
            let start = offset + 8;
            let end = start.checked_add(length)?;
            if end > data.len() {
                break;
            }
            if &data[offset..offset + 4] == b"EXIF" {
                let mut block = &data[start..end];
                if block.starts_with(b"Exif\0\0") {
                    block = &block[6..];
                }
                if block.len() >= 8 {
                    return Some((block, "webp"));
                }
                return None;
            }
            offset = end + (length & 1);
        }
        return None;
    }
    if data.len() >= 4 && data[0] == 0xFF && data[1] == 0xD8 {
        let mut offset = 2usize;
        while offset + 4 <= data.len() && data[offset] == 0xFF {
            let marker = data[offset + 1];
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            let length = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
            if length < 2 {
                break;
            }
            let end = offset + 2 + length;
            if end > data.len() {
                break;
            }
            if marker == 0xE1 && end >= offset + 10 && data[offset + 4..offset + 10] == *b"Exif\0\0"
            {
                let block = &data[offset + 10..end];
                if block.len() >= 8 {
                    return Some((block, "jpeg"));
                }
                return None;
            }
            offset = end;
        }
    }
    None
}

const TAG_MAKER_NOTE: u16 = 0x927C;

#[derive(Clone, Debug, Default)]
struct MakerNote {
    vendor: Option<String>,
    bytes: usize,
    strings: Vec<String>,
}

fn maker_note(block: &[u8]) -> Option<MakerNote> {
    let reader = TiffReader::new(block)?;
    let ifd0 = reader.ifd(reader.u32_at(4)? as usize);
    let make = ifd0
        .iter()
        .find(|entry| entry.tag == 0x010F)
        .and_then(|entry| reader.ascii(*entry));
    let mut note = None;
    let mut directories = vec![ifd0];
    while let Some(entries) = directories.pop() {
        for entry in entries {
            if entry.tag == TAG_MAKER_NOTE {
                let end = (entry.offset + entry.count as usize).min(reader.data.len());
                if end <= entry.offset {
                    continue;
                }
                let payload = &reader.data[entry.offset..end];
                let mut strings = Vec::new();
                let mut current = String::new();
                for byte in payload {
                    if byte.is_ascii_graphic() || *byte == b' ' {
                        current.push(*byte as char);
                    } else {
                        if current.len() >= 4 && current.chars().any(|ch| ch.is_ascii_alphabetic())
                        {
                            let text = current.trim().to_string();
                            if !strings.contains(&text) {
                                strings.push(text);
                            }
                        }
                        current.clear();
                    }
                }
                if current.len() >= 4 && current.chars().any(|ch| ch.is_ascii_alphabetic()) {
                    let text = current.trim().to_string();
                    if !strings.contains(&text) {
                        strings.push(text);
                    }
                }
                strings.retain(|text| text.len() <= 72);
                strings.truncate(12);
                let vendor = maker_vendor(make.as_deref(), &strings);
                note = Some(MakerNote {
                    vendor,
                    bytes: payload.len(),
                    strings,
                });
            } else if entry.tag == TAG_EXIF_IFD || entry.tag == TAG_GPS_IFD {
                if let Some(offset) = reader.u32_at(entry.offset) {
                    directories.push(reader.ifd(offset as usize));
                }
            }
        }
    }
    note
}

fn maker_vendor(make: Option<&str>, strings: &[String]) -> Option<String> {
    let haystack = format!(
        "{} {}",
        make.unwrap_or(""),
        strings.join(" ").to_ascii_lowercase()
    )
    .to_ascii_lowercase();
    for (needle, vendor) in [
        ("canon", "Canon"),
        ("nikon", "Nikon"),
        ("sony", "Sony"),
        ("fujifilm", "Fujifilm"),
        ("panasonic", "Panasonic"),
        ("olympus", "Olympus"),
        ("om digital", "OM Digital"),
        ("samsung", "Samsung"),
        ("apple", "Apple"),
        ("google", "Google"),
        ("dji", "DJI"),
        ("leica", "Leica"),
        ("pentax", "Pentax"),
        ("ricoh", "Ricoh"),
    ] {
        if haystack.contains(needle) {
            return Some(vendor.to_string());
        }
    }
    None
}

fn read_box_size(data: &[u8], index: usize) -> Option<(usize, usize)> {
    let size = u32::from_be_bytes(data.get(index..index + 4)?.try_into().ok()?);
    let header = if size == 1 { 16usize } else { 8usize };
    size_from_header(data, index, size, header)
}

fn size_from_header(data: &[u8], index: usize, size: u32, header: usize) -> Option<(usize, usize)> {
    let resolved = if size == 0 {
        data.len().saturating_sub(index)
    } else if size == 1 {
        let large = u64::from_be_bytes(data.get(index + 8..index + 16)?.try_into().ok()?);
        usize::try_from(large).ok()?
    } else {
        size as usize
    };
    if resolved < header || resolved > data.len().saturating_sub(index) {
        return None;
    }
    Some((resolved, header))
}

struct HeifBox<'a> {
    kind: [u8; 4],
    payload: &'a [u8],
}

fn heif_boxes<'a>(data: &'a [u8]) -> Vec<HeifBox<'a>> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index + 8 <= data.len() {
        let Some((size, header)) = read_box_size(data, index) else {
            break;
        };
        let kind = [
            data[index + 4],
            data[index + 5],
            data[index + 6],
            data[index + 7],
        ];
        let start = index + header;
        let end = index + size;
        if start > end || end > data.len() {
            break;
        }
        out.push(HeifBox {
            kind,
            payload: &data[start..end],
        });
        index = end;
    }
    out
}

fn heif_item_id_and_type(payload: &[u8]) -> Option<(u32, [u8; 4])> {
    if payload.len() < 12 {
        return None;
    }
    let version = payload[0];
    match version {
        2 => {
            let id = u16::from_be_bytes([payload[4], payload[5]]) as u32;
            let kind = [payload[8], payload[9], payload[10], payload[11]];
            Some((id, kind))
        }
        3 if payload.len() >= 14 => {
            let id = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let kind = [payload[10], payload[11], payload[12], payload[13]];
            Some((id, kind))
        }
        _ => None,
    }
}

fn heif_iloc_entry(payload: &[u8], wanted: u32) -> Option<(u64, u64)> {
    if payload.len() < 6 {
        return None;
    }
    let version = payload[0];
    let offset_size = payload[4] >> 4;
    let length_size = payload[4] & 0x0F;
    let base_size = payload[5] >> 4;
    let index_size = payload[5] & 0x0F;
    let mut cursor = 6usize;
    let count = if version < 2 {
        let value = u16::from_be_bytes(payload.get(cursor..cursor + 2)?.try_into().ok()?);
        cursor += 2;
        value as usize
    } else {
        let value = u32::from_be_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?);
        cursor += 4;
        value as usize
    };
    fn read_var(payload: &[u8], cursor: &mut usize, size: u8) -> Option<u64> {
        match size {
            0 => Some(0),
            4 => {
                let value = u32::from_be_bytes(payload.get(*cursor..*cursor + 4)?.try_into().ok()?);
                *cursor += 4;
                Some(value as u64)
            }
            8 => {
                let value = u64::from_be_bytes(payload.get(*cursor..*cursor + 8)?.try_into().ok()?);
                *cursor += 8;
                Some(value)
            }
            _ => None,
        }
    }
    for _ in 0..count.min(4096) {
        let id = if version < 2 {
            let value = u16::from_be_bytes(payload.get(cursor..cursor + 2)?.try_into().ok()?);
            cursor += 2;
            value as u32
        } else {
            let value = u32::from_be_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?);
            cursor += 4;
            value
        };
        let method = if version == 1 || version == 2 {
            let value = u16::from_be_bytes(payload.get(cursor..cursor + 2)?.try_into().ok()?);
            cursor += 2;
            value & 0x0F
        } else {
            0
        };
        cursor += 2; // data_reference_index
        let base = read_var(payload, &mut cursor, base_size)?;
        let extents = u16::from_be_bytes(payload.get(cursor..cursor + 2)?.try_into().ok()?);
        cursor += 2;
        let mut chosen = None;
        for _ in 0..extents.min(64) {
            if (version == 1 || version == 2) && index_size > 0 {
                let _ = read_var(payload, &mut cursor, index_size)?;
            }
            let offset = read_var(payload, &mut cursor, offset_size)?;
            let length = read_var(payload, &mut cursor, length_size)?;
            if method == 0 && id == wanted && chosen.is_none() {
                chosen = Some((base.saturating_add(offset), length));
            }
        }
        if let Some(found) = chosen {
            return Some(found);
        }
    }
    None
}

fn heif_exif(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return None;
    }
    let top = heif_boxes(data);
    let meta = top.iter().find(|item| &item.kind == b"meta")?;
    if meta.payload.len() < 4 {
        return None;
    }
    let meta_children = heif_boxes(&meta.payload[4..]);
    let mut exif_id = None;
    for child in &meta_children {
        if &child.kind != b"iinf" || child.payload.len() < 6 {
            continue;
        }
        let version = child.payload[0];
        let mut cursor = 4usize;
        let count = if version == 0 {
            let value = u16::from_be_bytes(child.payload.get(cursor..cursor + 2)?.try_into().ok()?);
            cursor += 2;
            value as usize
        } else {
            let value = u32::from_be_bytes(child.payload.get(cursor..cursor + 4)?.try_into().ok()?);
            cursor += 4;
            value as usize
        };
        let _ = count;
        for item in heif_boxes(&child.payload[cursor..]) {
            if &item.kind != b"infe" {
                continue;
            }
            if let Some((id, kind)) = heif_item_id_and_type(item.payload) {
                if &kind == b"Exif" {
                    exif_id = Some(id);
                }
            }
        }
    }
    let wanted = exif_id?;
    let iloc = meta_children.iter().find(|item| &item.kind == b"iloc")?;
    let (offset, length) = heif_iloc_entry(iloc.payload, wanted)?;
    let start = usize::try_from(offset).ok()?;
    let end = if length == 0 {
        data.len()
    } else {
        start.checked_add(usize::try_from(length).ok()?)?
    };
    if start >= end || end > data.len() {
        return None;
    }
    let payload = &data[start..end];
    let header_offset = u32::from_be_bytes(payload.get(0..4)?.try_into().ok()?) as usize;
    let candidates = [header_offset, header_offset.saturating_add(4), 4];
    for offset in candidates {
        let Some(block) = payload.get(offset..) else {
            continue;
        };
        if block.len() >= 8 && (&block[0..4] == b"II*\0" || &block[0..4] == b"MM\0*") {
            return Some(block);
        }
    }
    None
}

/// Every scalar tag found, as `(name, value)` pairs in reading order.
fn exif_fields(block: &[u8]) -> (Vec<(String, String)>, usize, bool) {
    let Some(reader) = TiffReader::new(block) else {
        return (Vec::new(), 0, false);
    };
    let Some(first) = reader.u32_at(4) else {
        return (Vec::new(), 0, false);
    };
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut has_gps = false;
    let mut count = 0usize;

    let mut pending: Vec<usize> = vec![first as usize];
    let mut visited = 0usize;
    while let Some(offset) = pending.pop() {
        visited += 1;
        if visited > 6 || offset == 0 || offset >= block.len() {
            continue;
        }
        for entry in reader.ifd(offset) {
            count += 1;
            match entry.tag {
                TAG_EXIF_IFD => {
                    if let Some(next) = reader.u32_at(entry.offset) {
                        pending.push(next as usize);
                    }
                }
                TAG_GPS_IFD => {
                    has_gps = true;
                    if let Some(next) = reader.u32_at(entry.offset) {
                        pending.push(next as usize);
                    }
                }
                _ => {}
            }
            let Some(name) = tag_name(entry.tag) else {
                continue;
            };
            if let Some(text) = reader.ascii(entry) {
                fields.push((name.to_string(), text));
            } else {
                let numbers = reader.numbers(entry);
                if !numbers.is_empty() {
                    let value = if matches!(entry.kind, 5 | 10) {
                        format!("{:.4}", numbers[0])
                    } else {
                        numbers
                            .iter()
                            .map(|value| format!("{value:.0}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    fields.push((name.to_string(), value));
                }
            }
        }
    }

    (fields, count, has_gps)
}

/// Decimal degrees from three GPS rationals plus a hemisphere reference.
fn gps_degrees(values: &[f64], reference: &str) -> Option<f64> {
    if values.len() < 3 {
        return None;
    }
    let decimal = values[0] + values[1] / 60.0 + values[2] / 3600.0;
    if decimal.abs() > 180.0 {
        return None;
    }
    Some(
        if reference.eq_ignore_ascii_case("S") || reference.eq_ignore_ascii_case("W") {
            -decimal
        } else {
            decimal
        },
    )
}

fn gps_coordinates(block: &[u8]) -> Option<(f64, f64)> {
    let reader = TiffReader::new(block)?;
    let first = reader.u32_at(4)? as usize;
    let entries = reader.ifd(first);
    let gps_offset = entries
        .iter()
        .find(|entry| entry.tag == TAG_GPS_IFD)
        .and_then(|entry| reader.u32_at(entry.offset))? as usize;
    let gps = reader.ifd(gps_offset);

    let mut latitude: Option<f64> = None;
    let mut longitude: Option<f64> = None;
    let mut lat_ref = "N".to_string();
    let mut lon_ref = "E".to_string();
    for entry in gps {
        match entry.tag {
            1 => {
                if let Some(text) = reader.ascii(entry) {
                    lat_ref = text;
                }
            }
            2 => {
                latitude = gps_degrees(&reader.numbers(entry), &lat_ref);
            }
            3 => {
                if let Some(text) = reader.ascii(entry) {
                    lon_ref = text;
                }
            }
            4 => {
                longitude = gps_degrees(&reader.numbers(entry), &lon_ref);
            }
            _ => {}
        }
    }
    Some((latitude?, longitude?))
}

static EXIF_PARAMS: [ParamSpec; 1] = [ParamSpec {
    key: "path",
    label: "Image path",
    kind: ParamKind::Text,
    default: "",
    help: "JPEG, PNG, WebP, HEIF/HEIC or TIFF on this machine. The file is read, never modified.",
}];

static EXIF_META: ModuleMeta = ModuleMeta {
    id: "analysis.exif",
    name: "EXIF metadata",
    category: Category::Analysis,
    summary: "Reads camera, timestamp and GPS tags from JPEG, PNG, WebP, HEIF or TIFF metadata, including maker notes, and scores exposure risk.",
    params: &EXIF_PARAMS,
};

pub struct ExifReader;

#[async_trait]
impl Module for ExifReader {
    fn meta(&self) -> &'static ModuleMeta {
        &EXIF_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let path = params.str("path")?;
        let data = std::fs::read(path)
            .map_err(|err| Error::other(format!("could not read `{path}`: {err}")))?;
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "file",
            format!("{} · {}", path, crate::utils::fmt_bytes(data.len() as u64)),
        ));
        if let Ok(metadata) = std::fs::metadata(path) {
            if let Ok(modified) = metadata.modified() {
                out.push(Finding::info("modified", crate::utils::fmt_time(modified)));
            }
            out.push(Finding::info(
                "read-only",
                if metadata.permissions().readonly() {
                    "yes"
                } else {
                    "no"
                },
            ));
        }

        let Some((block, container)) = exif_block(&data) else {
            out.push(Finding::warn(
                "exif",
                "no TIFF/EXIF payload found (JPEG APP1, PNG eXIf, WebP EXIF, HEIF Exif item and TIFF are supported)",
            ));
            return Ok(out.with_data(json!({"has_exif": false})));
        };

        out.push(Finding::info("container", container));
        let maker = maker_note(block);
        let (fields, count, has_gps) = exif_fields(block);
        if fields.is_empty() {
            out.push(Finding::warn(
                "exif",
                "EXIF block present but no readable tags",
            ));
        } else {
            out.push(Finding::ok(
                "exif",
                format!("{count} tag(s) across the parsed directories"),
            ));
        }
        for (name, value) in fields.iter().take(12) {
            out.push(Finding::info(
                name.clone(),
                crate::utils::truncate(value, 80),
            ));
        }
        let coordinates = gps_coordinates(block);
        let mut exposure: Vec<&'static str> = Vec::new();
        let mut severity = false;
        if let Some((latitude, longitude)) = coordinates {
            out.push(Finding::high(
                "gps",
                format!("{latitude:.6}, {longitude:.6}"),
            ));
            exposure.push("gps coordinates");
            severity = true;
        } else if has_gps {
            out.push(Finding::warn(
                "gps",
                "GPS directory present without usable coordinates",
            ));
            exposure.push("gps directory");
        }
        if fields
            .iter()
            .any(|(name, _)| name == "model" || name == "make")
        {
            exposure.push("camera model");
        }
        if fields
            .iter()
            .any(|(name, _)| name == "captured" || name == "modified")
        {
            exposure.push("timestamps");
        }
        if fields.iter().any(|(name, _)| name == "software") {
            exposure.push("editing software");
        }
        if let Some(orientation) = fields
            .iter()
            .find(|(name, _)| name == "orientation")
            .map(|(_, value)| value.clone())
        {
            out.push(Finding::info("orientation", orientation));
        }

        if let Some(note) = &maker {
            out.push(Finding::warn(
                "maker note",
                format!(
                    "{} · {} bytes · {} printable string(s)",
                    note.vendor.as_deref().unwrap_or("vendor unknown"),
                    note.bytes,
                    note.strings.len()
                ),
            ));
            for text in note.strings.iter().take(6) {
                out.push(Finding::info(
                    "maker string",
                    crate::utils::truncate(text, 72),
                ));
            }
            exposure.push("manufacturer maker note");
        }

        if exposure.is_empty() {
            out.push(Finding::ok("exposure", "no identifying tags found"));
        } else {
            let text = exposure.join(", ");
            if severity {
                out.push(Finding::high(
                    "exposure",
                    format!("{text} — strip before publishing"),
                ));
            } else {
                out.push(Finding::warn("exposure", text));
            }
        }
        out.note("orientation tag value 6 means the pixels are stored rotated 90 degrees");

        Ok(out.with_data(json!({
            "has_exif": true,
            "tags": count,
            "fields": fields.iter().map(|(name, value)| json!({"tag": name, "value": value})).collect::<Vec<_>>(),
            "gps": coordinates.map(|(lat, lon)| json!({"latitude": lat, "longitude": lon})),
            "exposure": exposure,
            "maker_note": maker.as_ref().map(|note| json!({
                "vendor": note.vendor,
                "bytes": note.bytes,
                "strings": note.strings,
            })),
        })))
    }
}

// ---------------------------------------------------------------------------
// Identifier validation
// ---------------------------------------------------------------------------

static IDENTIFIER_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "kind",
        label: "Kind",
        kind: ParamKind::Choice(&["auto", "card", "iban", "imei"]),
        default: "auto",
        help: "`auto` decides from the shape of the value.",
    },
    ParamSpec {
        key: "value",
        label: "Value",
        kind: ParamKind::Text,
        default: "",
        help: "Check digits are verified offline; nothing is charged or queried.",
    },
];

static IDENTIFIER_META: ModuleMeta = ModuleMeta {
    id: "analysis.identifiers",
    name: "Identifier checks",
    category: Category::Analysis,
    summary: "Verifies card, IBAN and IMEI check digits and names the issuing scheme.",
    params: &IDENTIFIER_PARAMS,
};

pub struct Identifiers;

fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(value) = ch.to_digit(10) else {
            return false;
        };
        let mut value = value;
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    !digits.is_empty() && sum % 10 == 0
}

fn card_scheme(digits: &str) -> &'static str {
    let prefix2 = digits.get(0..2).unwrap_or("");
    let prefix4 = digits.get(0..4).unwrap_or("");
    let first = digits.chars().next().unwrap_or('0');
    match () {
        _ if prefix2 == "34" || prefix2 == "37" => "American Express",
        _ if prefix4.parse::<u16>().unwrap_or(0) >= 5100
            && prefix4.parse::<u16>().unwrap_or(0) <= 5599 =>
        {
            "Mastercard"
        }
        _ if prefix2 == "22" || prefix2 == "27" => "Mastercard",
        _ if first == '4' => "Visa",
        _ if prefix4 == "6011" || prefix2 == "65" => "Discover",
        _ if digits.starts_with("3528") || digits.starts_with("3530") => "JCB",
        _ if prefix2 == "62" => "UnionPay",
        _ if prefix2 == "50" || prefix2 == "56" || prefix2 == "57" || prefix2 == "58" => "Maestro",
        _ => "unknown scheme",
    }
}

/// IBAN country code → total length (including the check digits).
fn iban_length(country: &str) -> Option<usize> {
    Some(match country {
        "AL" => 28,
        "AD" => 24,
        "AT" => 20,
        "AZ" => 28,
        "BH" => 22,
        "BY" => 28,
        "BE" => 16,
        "BA" => 20,
        "BR" => 29,
        "BG" => 22,
        "CR" => 22,
        "HR" => 21,
        "CY" => 28,
        "CZ" => 24,
        "DK" => 18,
        "DO" => 28,
        "EE" => 20,
        "EG" => 29,
        "FO" => 18,
        "FI" => 18,
        "FR" => 27,
        "GE" => 22,
        "DE" => 22,
        "GI" => 23,
        "GR" => 27,
        "GL" => 18,
        "GT" => 28,
        "HU" => 28,
        "IS" => 26,
        "IQ" => 23,
        "IE" => 22,
        "IL" => 23,
        "IT" => 27,
        "JO" => 30,
        "KZ" => 20,
        "XK" => 20,
        "KW" => 30,
        "LV" => 21,
        "LB" => 28,
        "LI" => 21,
        "LT" => 20,
        "LU" => 20,
        "MK" => 19,
        "MT" => 31,
        "MR" => 27,
        "MU" => 30,
        "MD" => 24,
        "MC" => 27,
        "ME" => 22,
        "NL" => 18,
        "NO" => 15,
        "PK" => 24,
        "PS" => 29,
        "PL" => 28,
        "PT" => 25,
        "QA" => 29,
        "RO" => 24,
        "LC" => 32,
        "SM" => 27,
        "ST" => 25,
        "SA" => 24,
        "RS" => 22,
        "SC" => 31,
        "SK" => 24,
        "SI" => 19,
        "ES" => 24,
        "SE" => 24,
        "CH" => 21,
        "TL" => 23,
        "TN" => 24,
        "TR" => 26,
        "UA" => 29,
        "AE" => 23,
        "GB" => 22,
        "VA" => 22,
        "VG" => 24,
        _ => return None,
    })
}

fn iban_mod97_ok(raw: &str) -> bool {
    let text: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    if text.len() < 5 {
        return false;
    }
    let rearranged = format!("{}{}", &text[4..], &text[..4]);
    let mut remainder: u32 = 0;
    for ch in rearranged.chars() {
        let value = match ch {
            '0'..='9' => ch as u32 - '0' as u32,
            'A'..='Z' => ch as u32 - 'A' as u32 + 10,
            _ => return false,
        };
        if value >= 10 {
            remainder = (remainder * 100 + value) % 97;
        } else {
            remainder = (remainder * 10 + value) % 97;
        }
    }
    remainder == 1
}

fn imei_luhn_ok(digits: &str) -> bool {
    if digits.len() != 15 {
        return false;
    }
    // Luhn over the first 14 digits must produce the 15th check digit.
    let body = &digits[..14];
    let mut sum = 0u32;
    for (index, ch) in body.chars().enumerate() {
        let Some(mut value) = ch.to_digit(10) else {
            return false;
        };
        if index % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    let check = (10 - sum % 10) % 10;
    digits.chars().last().and_then(|ch| ch.to_digit(10)) == Some(check)
}

#[async_trait]
impl Module for Identifiers {
    fn meta(&self) -> &'static ModuleMeta {
        &IDENTIFIER_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let raw = params.str("value")?;
        let kind = params.opt("kind").unwrap_or("auto").to_ascii_lowercase();
        // Keep only ASCII alphanumerics so every slice below is on a boundary.
        let compact: String = raw
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric())
            .collect();
        let digits: String = compact.chars().filter(|ch| ch.is_ascii_digit()).collect();
        let mut out = ModuleOutput::new();

        let guessed = if kind != "auto" {
            kind.as_str()
        } else if compact.len() == 15 && compact.chars().all(|ch| ch.is_ascii_digit()) {
            "imei"
        } else if compact.len() >= 5
            && compact[..2].chars().all(|ch| ch.is_ascii_alphabetic())
            && compact[2..4].chars().all(|ch| ch.is_ascii_digit())
        {
            "iban"
        } else {
            "card"
        };

        match guessed {
            "card" => {
                if !(12..=19).contains(&digits.len()) {
                    out.push(Finding::high(
                        "card",
                        format!("{} digits is outside the 12..=19 range", digits.len()),
                    ));
                } else if luhn_ok(&digits) {
                    out.push(Finding::ok("luhn", "check digit is valid"));
                    out.push(Finding::info("scheme", card_scheme(&digits)));
                    out.push(Finding::info(
                        "iin",
                        digits[..6.min(digits.len())].to_string(),
                    ));
                } else {
                    out.push(Finding::high("luhn", "check digit is invalid"));
                }
                out.push(Finding::info(
                    "masked",
                    format!(
                        "**** **** **** {}",
                        &digits[digits.len().saturating_sub(4)..]
                    ),
                ));
            }
            "iban" => {
                let country = compact[..2].to_ascii_uppercase();
                match iban_length(&country) {
                    None => out.push(Finding::high(
                        "country",
                        format!("`{country}` is not a known IBAN country"),
                    )),
                    Some(expected) => {
                        if compact.len() != expected {
                            out.push(Finding::high(
                                "length",
                                format!(
                                    "{country} IBANs are {expected} characters, this is {}",
                                    compact.len()
                                ),
                            ));
                        } else {
                            out.push(Finding::ok(
                                "length",
                                format!("{expected} characters as expected"),
                            ));
                        }
                    }
                }
                if iban_mod97_ok(&compact) {
                    out.push(Finding::ok("mod 97", "check digits are valid"));
                } else {
                    out.push(Finding::high("mod 97", "check digits are invalid"));
                }
                out.push(Finding::info(
                    "bban",
                    compact.get(4..).unwrap_or("").to_string(),
                ));
            }
            "imei" => {
                if imei_luhn_ok(&digits) {
                    out.push(Finding::ok("luhn", "IMEI check digit is valid"));
                } else {
                    out.push(Finding::high("luhn", "IMEI check digit is invalid"));
                }
                out.push(Finding::info(
                    "tac",
                    digits[..8.min(digits.len())].to_string(),
                ));
                out.push(Finding::info(
                    "serial",
                    digits.get(8..14).unwrap_or("").to_string(),
                ));
            }
            other => {
                return Err(Error::bad(
                    "kind",
                    format!("`{other}` is not one of auto, card, iban or imei"),
                ))
            }
        }
        out.note("check digits prove shape only: they say nothing about whether an account exists");

        Ok(out.with_data(json!({
            "kind": guessed,
            "length": compact.len(),
        })))
    }
}

// ---------------------------------------------------------------------------
// Secret scanning
// ---------------------------------------------------------------------------

static SECRET_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "path",
        label: "File or directory",
        kind: ParamKind::Text,
        default: "",
        help: "Scanned locally; values are redacted in the report.",
    },
    ParamSpec {
        key: "max_matches",
        label: "Max matches",
        kind: ParamKind::Number,
        default: "40",
        help: "Upper bound on reported matches, 1-500.",
    },
];

static SECRET_META: ModuleMeta = ModuleMeta {
    id: "analysis.secret_scan",
    name: "Secret scanning",
    category: Category::Analysis,
    summary: "Finds credentials committed in local files, with the value redacted in the report.",
    params: &SECRET_PARAMS,
};

pub struct SecretScan;

#[derive(Clone, Copy)]
struct PrefixRule {
    label: &'static str,
    prefix: &'static str,
    min_rest: usize,
}

const PREFIX_RULES: [PrefixRule; 8] = [
    PrefixRule {
        label: "aws access key id",
        prefix: "AKIA",
        min_rest: 16,
    },
    PrefixRule {
        label: "github token",
        prefix: "ghp_",
        min_rest: 30,
    },
    PrefixRule {
        label: "github fine-grained token",
        prefix: "github_pat_",
        min_rest: 20,
    },
    PrefixRule {
        label: "slack token",
        prefix: "xoxb-",
        min_rest: 20,
    },
    PrefixRule {
        label: "google api key",
        prefix: "AIza",
        min_rest: 30,
    },
    PrefixRule {
        label: "stripe live key",
        prefix: "sk_live_",
        min_rest: 20,
    },
    PrefixRule {
        label: "discord bot token",
        prefix: "MT",
        min_rest: 50,
    },
    PrefixRule {
        label: "openai key",
        prefix: "sk-",
        min_rest: 24,
    },
];

const KEYWORDS: [&str; 5] = ["api_key", "apikey", "secret", "token", "password"];

fn redact(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "…".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}…{tail} ({} chars)", chars.len())
}

fn token_after(line: &str, prefix: &str, min_rest: usize) -> Option<String> {
    let start = line.find(prefix)?;
    let rest: String = line[start + prefix.len()..]
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-' || *ch == '.')
        .collect();
    if rest.len() >= min_rest {
        Some(format!("{prefix}{rest}"))
    } else {
        None
    }
}

/// A `key = value` style assignment of a long opaque value.
fn assignment(line: &str) -> Option<(String, String)> {
    let lower = line.to_ascii_lowercase();
    for keyword in KEYWORDS {
        let Some(index) = lower.find(keyword) else {
            continue;
        };
        // Accept `key = value`, `key: value`, `"key": "value"` and `KEY=value`.
        let mut rest = line[index + keyword.len()..].trim_start();
        rest = rest.trim_start_matches(['"', '\'', ' ']);
        let Some(rest) = rest.strip_prefix(['=', ':']) else {
            continue;
        };
        let rest = rest.trim_start().trim_start_matches(['"', '\'', ' ']);
        if let Some(value) = value_run(rest) {
            return Some((keyword.to_string(), value));
        }
    }
    None
}

fn value_run(text: &str) -> Option<String> {
    let trimmed = text.trim_start_matches([' ', '"', '\'']);
    let value: String = trimmed
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || "_-.+/=@".contains(*ch))
        .collect();
    if value.len() >= 12 && value.chars().any(|ch| ch.is_ascii_digit()) {
        Some(value)
    } else {
        None
    }
}

fn scan_line(line: &str) -> Vec<(String, String)> {
    let mut hits: Vec<(String, String)> = Vec::new();
    for rule in PREFIX_RULES {
        if let Some(token) = token_after(line, rule.prefix, rule.min_rest) {
            hits.push((rule.label.to_string(), redact(&token)));
        }
    }
    if line.contains("BEGIN") && line.contains("PRIVATE KEY") {
        hits.push((
            "private key block".to_string(),
            "-----BEGIN … PRIVATE KEY-----".to_string(),
        ));
    }
    if line.contains("eyJ") && line.matches('.').count() >= 2 {
        hits.push(("json web token".to_string(), "eyJ…".to_string()));
    }
    if let Some((keyword, value)) = assignment(line) {
        hits.push((format!("{keyword} assignment"), redact(&value)));
    }
    hits
}

fn collect_files(root: &Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    if out.len() >= 200 || depth > 4 {
        return;
    }
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, depth + 1, out);
        } else if path.is_file() {
            out.push(path);
        }
        if out.len() >= 200 {
            break;
        }
    }
}

#[async_trait]
impl Module for SecretScan {
    fn meta(&self) -> &'static ModuleMeta {
        &SECRET_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let path = params.str("path")?;
        let limit = params.u64_or("max_matches", 40).clamp(1, 500) as usize;
        let root = Path::new(path);
        if !root.exists() {
            return Err(Error::bad("path", format!("`{path}` does not exist")));
        }

        let mut files: Vec<std::path::PathBuf> = Vec::new();
        collect_files(root, 0, &mut files);
        files.sort();

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "files",
            format!("{} candidate file(s)", files.len()),
        ));

        let mut matches: Vec<serde_json::Value> = Vec::new();
        let mut scanned = 0usize;
        for file in files.iter() {
            ctx.check()?;
            let Ok(metadata) = file.metadata() else {
                continue;
            };
            if metadata.len() > 2 * 1024 * 1024 {
                continue;
            }
            let Ok(bytes) = std::fs::read(file) else {
                continue;
            };
            if bytes.contains(&0) {
                continue;
            }
            scanned += 1;
            let text = String::from_utf8_lossy(&bytes);
            for (number, line) in text.lines().enumerate() {
                if matches.len() >= limit {
                    break;
                }
                if line.len() > 4000 {
                    continue;
                }
                for (label, redacted) in scan_line(line) {
                    out.push(Finding::high(
                        label.clone(),
                        format!("{}:{} {redacted}", file.display(), number + 1),
                    ));
                    matches.push(json!({
                        "file": file.display().to_string(),
                        "line": number + 1,
                        "kind": label,
                        "redacted": redacted,
                    }));
                }
            }
            if matches.len() >= limit {
                break;
            }
        }

        out.push(Finding::info("scanned", format!("{scanned} text file(s)")));
        if matches.is_empty() {
            out.push(Finding::ok("result", "no credential patterns matched"));
        } else {
            out.note(
                "rotate any real credential found here; the report only keeps 4 leading characters",
            );
        }

        Ok(out.with_data(json!({
            "root": path,
            "files_scanned": scanned,
            "matches": matches,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn build_tiff(make: &str, orientation: u16, gps: bool) -> Vec<u8> {
        // Little-endian TIFF with IFD0 holding Make + Orientation (+ GPS pointer).
        let mut data = Vec::new();
        data.extend_from_slice(b"II*\0");
        let ifd_offset = 8u32;
        data.extend_from_slice(&ifd_offset.to_le_bytes());
        let entries = if gps { 3u16 } else { 2u16 };
        data.extend_from_slice(&entries.to_le_bytes());
        let make_value_offset = 8 + 2 + entries as u32 * 12 + 4;

        // Entry: Make (ASCII)
        data.extend_from_slice(&0x010Fu16.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&((make.len() + 1) as u32).to_le_bytes());
        data.extend_from_slice(&make_value_offset.to_le_bytes());

        // Entry: Orientation (SHORT, inline)
        data.extend_from_slice(&0x0112u16.to_le_bytes());
        data.extend_from_slice(&3u16.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        let mut inline = [0u8; 4];
        inline[..2].copy_from_slice(&orientation.to_le_bytes());
        data.extend_from_slice(&inline);

        let gps_pointer_entry = if gps { 1 } else { 0 };
        for _ in 0..gps_pointer_entry {
            // Entry: GPS IFD pointer
            data.extend_from_slice(&0x8825u16.to_le_bytes());
            data.extend_from_slice(&4u16.to_le_bytes());
            data.extend_from_slice(&1u32.to_le_bytes());
            let gps_offset = make_value_offset + make.len() as u32 + 1;
            data.extend_from_slice(&gps_offset.to_le_bytes());
        }
        data.extend_from_slice(&0u32.to_le_bytes()); // next IFD

        data.extend_from_slice(make.as_bytes());
        data.push(0);

        if gps {
            // GPS IFD: latitude ref "N", latitude 51/1 30/1 0/1
            let gps_offset = (make_value_offset + make.len() as u32 + 1) as usize;
            let _ = gps_offset;
            let ref_offset = (data.len() + 2 + 4 * 12 + 4) as u32;
            data.extend_from_slice(&4u16.to_le_bytes());
            // ref entry
            data.extend_from_slice(&1u16.to_le_bytes());
            data.extend_from_slice(&2u16.to_le_bytes());
            data.extend_from_slice(&2u32.to_le_bytes());
            data.extend_from_slice(&ref_offset.to_le_bytes());
            // latitude entry
            data.extend_from_slice(&2u16.to_le_bytes());
            data.extend_from_slice(&5u16.to_le_bytes());
            data.extend_from_slice(&3u32.to_le_bytes());
            let values_offset = ref_offset + 2;
            data.extend_from_slice(&values_offset.to_le_bytes());
            // longitude ref entry (missing on purpose: no coordinates)
            data.extend_from_slice(&3u16.to_le_bytes());
            data.extend_from_slice(&2u16.to_le_bytes());
            data.extend_from_slice(&2u32.to_le_bytes());
            data.extend_from_slice(&ref_offset.to_le_bytes());
            // altitude-like entry
            data.extend_from_slice(&6u16.to_le_bytes());
            data.extend_from_slice(&5u16.to_le_bytes());
            data.extend_from_slice(&1u32.to_le_bytes());
            data.extend_from_slice(&values_offset.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(b"N\0");
            for value in [51u32, 1, 30, 1, 0, 1] {
                data.extend_from_slice(&value.to_le_bytes());
            }
        }

        data
    }

    #[test]
    fn reads_make_and_orientation() {
        let data = build_tiff("AcmeCam", 6, false);
        let (block, container) = exif_block(&data).expect("tiff block");
        assert_eq!(container, "tiff");
        let (fields, count, has_gps) = exif_fields(block);
        assert!(count >= 2);
        assert!(!has_gps);
        assert!(fields
            .iter()
            .any(|(name, value)| name == "make" && value == "AcmeCam"));
        assert!(fields
            .iter()
            .any(|(name, value)| name == "orientation" && value == "6"));
    }

    #[test]
    fn finds_jpeg_embedded_exif() {
        let tiff = build_tiff("Phone", 1, false);
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x00];
        let payload_len = (tiff.len() + 8) as u16;
        jpeg[4..6].copy_from_slice(&payload_len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        let (block, container) = exif_block(&jpeg).expect("embedded block");
        assert_eq!(container, "jpeg");
        let (fields, _, _) = exif_fields(block);
        assert!(fields.iter().any(|(name, _)| name == "make"));
    }

    #[test]
    fn gps_directory_without_coordinates_is_not_a_fix() {
        let data = build_tiff("Cam", 1, true);
        let block = exif_block(&data)
            .map(|(block, _)| block)
            .expect("tiff block");
        let (_, _, has_gps) = exif_fields(block);
        assert!(has_gps);
        assert!(gps_coordinates(block).is_none());
    }

    #[test]
    fn gps_degrees_converts_dms() {
        let value = gps_degrees(&[51.0, 30.0, 0.0], "N").unwrap();
        assert!((value - 51.5).abs() < 1e-9);
        let south = gps_degrees(&[33.0, 51.0, 54.0], "S").unwrap();
        assert!(south < 0.0);
        assert!(gps_degrees(&[10.0], "N").is_none());
    }

    #[test]
    fn validates_luhn_card_and_imei() {
        assert!(luhn_ok("4111111111111111"));
        assert!(!luhn_ok("4111111111111112"));
        assert_eq!(card_scheme("4111111111111111"), "Visa");
        assert_eq!(card_scheme("5555555555554444"), "Mastercard");
        assert_eq!(card_scheme("378282246310005"), "American Express");
        assert!(imei_luhn_ok("490154203237518"));
        assert!(!imei_luhn_ok("490154203237519"));
        assert!(!imei_luhn_ok("49015420323751"));
    }

    #[test]
    fn validates_iban_check_digits() {
        assert!(iban_mod97_ok("GB82 WEST 1234 5698 7654 32"));
        assert!(!iban_mod97_ok("GB82 WEST 1234 5698 7654 33"));
        assert_eq!(iban_length("GB"), Some(22));
        assert_eq!(iban_length("ZZ"), None);
        assert!(iban_mod97_ok("DE89370400440532013000"));
    }

    #[test]
    fn redaction_keeps_only_the_edges() {
        let value = redact("AKIAIOSFODNN7EXAMPLE");
        assert!(value.starts_with("AKIA"));
        assert!(value.contains("example".chars().last().unwrap()) || value.contains('…'));
        assert!(!value.contains("IOSFODNN"));
    }

    #[test]
    fn detects_tokens_and_assignments() {
        let hits = scan_line("aws_key = AKIAIOSFODNN7EXAMPLE");
        assert!(hits.iter().any(|(label, _)| label.contains("aws")));
        let hits = scan_line("api_key: \"abcdef1234567890abcdef\"");
        assert!(!hits.is_empty());
        let hits = scan_line("just a sentence about tokens");
        assert!(hits.is_empty());
    }
}

#[cfg(test)]
mod exif_container_tests {
    use super::tests::build_tiff;
    use super::*;

    #[test]
    fn finds_png_exif_chunk() {
        let tiff = build_tiff("PngCam", 3, false);
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&(tiff.len() as u32).to_be_bytes());
        png.extend_from_slice(b"eXIf");
        png.extend_from_slice(&tiff);
        png.extend_from_slice(&[0, 0, 0, 0]);
        let (block, container) = exif_block(&png).expect("png exif");
        assert_eq!(container, "png");
        let (fields, _, _) = exif_fields(block);
        assert!(fields
            .iter()
            .any(|(name, value)| name == "make" && value == "PngCam"));
    }

    #[test]
    fn finds_webp_exif_chunk() {
        let tiff = build_tiff("WebCam", 1, false);
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&(20u32 + tiff.len() as u32).to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(b"EXIF");
        webp.extend_from_slice(&(tiff.len() as u32).to_le_bytes());
        webp.extend_from_slice(&tiff);
        if tiff.len() % 2 == 1 {
            webp.push(0);
        }
        let (block, container) = exif_block(&webp).expect("webp exif");
        assert_eq!(container, "webp");
        let (fields, _, _) = exif_fields(block);
        assert!(fields
            .iter()
            .any(|(name, value)| name == "make" && value == "WebCam"));
    }
    fn boxed(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn finds_heif_exif_item() {
        let tiff = build_tiff("Apple", 1, false);
        let mut exif = vec![0, 0, 0, 6];
        exif.extend_from_slice(b"Exif\0\0");
        exif.extend_from_slice(&tiff);

        let mut ftyp = Vec::new();
        ftyp.extend_from_slice(b"heic");
        ftyp.extend_from_slice(&0u32.to_be_bytes());
        ftyp.extend_from_slice(b"heic");
        let ftyp = boxed(b"ftyp", &ftyp);
        let mdat = boxed(b"mdat", &exif);
        let item_offset = (ftyp.len() + 8) as u32;

        let mut infe = vec![2, 0, 0, 0, 0, 1, 0, 0];
        infe.extend_from_slice(b"Exif");
        infe.extend_from_slice(b"Exif\0");
        let infe = boxed(b"infe", &infe);
        let mut iinf = vec![0, 0, 0, 0, 0, 1];
        iinf.extend_from_slice(&infe);

        let mut iloc = vec![0, 0, 0, 0, 0x44, 0x00, 0, 1, 0, 1, 0, 0, 0, 1];
        iloc.extend_from_slice(&item_offset.to_be_bytes());
        iloc.extend_from_slice(&(exif.len() as u32).to_be_bytes());
        let iloc = boxed(b"iloc", &iloc);

        let mut meta = vec![0, 0, 0, 0];
        meta.extend_from_slice(&boxed(b"iinf", &iinf));
        meta.extend_from_slice(&iloc);
        let meta = boxed(b"meta", &meta);

        let mut heif = ftyp;
        heif.extend_from_slice(&mdat);
        heif.extend_from_slice(&meta);

        let (block, container) = exif_block(&heif).expect("heif exif");
        assert_eq!(container, "heif");
        let (fields, _, _) = exif_fields(block);
        assert!(fields
            .iter()
            .any(|(name, value)| name == "make" && value == "Apple"));
    }

    #[test]
    fn reads_maker_note_strings_and_vendor() {
        let note = b"Apple iOS\0SERIAL12345XYZ\0";
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\0");
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&0x927Cu16.to_le_bytes());
        tiff.extend_from_slice(&7u16.to_le_bytes());
        tiff.extend_from_slice(&(note.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&26u32.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(note);

        let parsed = maker_note(&tiff).expect("maker note");
        assert_eq!(parsed.vendor.as_deref(), Some("Apple"));
        assert!(parsed.strings.iter().any(|text| text == "Apple iOS"));
        assert!(parsed.strings.iter().any(|text| text == "SERIAL12345XYZ"));
    }
}
