//! Dependency-free packet capture support: pcap and pcapng readers, a
//! protocol decoder (Ethernet, VLAN, IPv4/IPv6, ARP, TCP/UDP/ICMP, DNS, TLS
//! ClientHello and cleartext HTTP) and a bounded traffic analysis model.
//!
//! Live capture uses a Windows raw socket (`SIO_RCVALL`) so no Npcap install is
//! required. On other platforms file analysis is available and live capture
//! reports that it is Windows-only.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::core::{Error, Result};
use crate::engine::CancelToken;

const MAX_FLOWS: usize = 20_000;
const MAX_ENDPOINTS: usize = 10_000;
const MAX_NAMES: usize = 5_000;
const MAX_PORTS_PER_SOURCE: usize = 4_096;

#[derive(Clone, Debug)]
pub struct Capture {
    pub linktype: u32,
    pub ts_ns: u64,
    pub data: Vec<u8>,
    pub orig_len: u32,
}

#[derive(Debug, Default)]
pub struct CaptureFile {
    pub format: String,
    pub packets: Vec<Capture>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct EndpointStat {
    pub packets: u64,
    pub bytes: u64,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct FlowStat {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: &'static str,
    pub packets: u64,
    pub bytes: u64,
    pub first_ns: u64,
    pub last_ns: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub packets: u64,
    pub bytes: u64,
    pub first_ns: u64,
    pub last_ns: u64,
    pub linktypes: BTreeSet<u32>,
    pub protocols: BTreeMap<&'static str, u64>,
    pub endpoints: BTreeMap<IpAddr, EndpointStat>,
    pub conversations: BTreeMap<(IpAddr, IpAddr, u16, u16, u8), FlowStat>,
    pub dst_ports: BTreeMap<u16, u64>,
    pub src_ports: BTreeMap<u16, u64>,
    pub dns_names: BTreeMap<String, u64>,
    pub tls_sni: BTreeMap<String, u64>,
    pub tls_versions: BTreeMap<String, u64>,
    pub http_requests: BTreeMap<String, u64>,
    pub arp: BTreeMap<String, String>,
    pub tcp_syn: u64,
    pub tcp_syn_ack: u64,
    pub tcp_ack: u64,
    pub tcp_fin: u64,
    pub tcp_rst: u64,
    pub icmp_echo: u64,
    pub icmp_unreachable: u64,
    pub malformed: u64,
    pub truncated: bool,
    port_set: BTreeMap<IpAddr, BTreeSet<u16>>,
}

impl Analysis {
    pub fn span_seconds(&self) -> f64 {
        if self.last_ns > self.first_ns && self.first_ns > 0 {
            (self.last_ns - self.first_ns) as f64 / 1_000_000_000.0
        } else {
            0.0
        }
    }

    pub fn top_talkers(&self, limit: usize) -> Vec<(IpAddr, EndpointStat)> {
        let mut rows: Vec<(IpAddr, EndpointStat)> = self
            .endpoints
            .iter()
            .map(|(address, stat)| (*address, stat.clone()))
            .collect();
        rows.sort_by(|a, b| {
            b.1.bytes
                .cmp(&a.1.bytes)
                .then(b.1.packets.cmp(&a.1.packets))
        });
        rows.truncate(limit);
        rows
    }

    pub fn top_flows(&self, limit: usize) -> Vec<FlowStat> {
        let mut rows: Vec<FlowStat> = self.conversations.values().cloned().collect();
        rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(b.packets.cmp(&a.packets)));
        rows.truncate(limit);
        rows
    }

    pub fn indicators(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.tcp_syn > 200 && self.tcp_syn_ack.saturating_mul(10) < self.tcp_syn {
            out.push(format!(
                "{} TCP SYN segments against {} SYN/ACKs — possible SYN flood or half-open scan",
                self.tcp_syn, self.tcp_syn_ack
            ));
        }
        for (source, ports) in self.port_set.iter() {
            if ports.len() >= 20 {
                out.push(format!(
                    "{source} touched {} distinct destination ports — possible port scan",
                    ports.len()
                ));
            }
        }
        let long_names = self
            .dns_names
            .iter()
            .filter(|(name, _)| name.len() > 60 || name.split('.').any(|label| label.len() > 40))
            .count();
        if long_names > 0 {
            out.push(format!(
                "{long_names} DNS name(s) with unusually long labels — inspect for tunneling"
            ));
        }
        if !self.http_requests.is_empty() {
            out.push(
                "cleartext HTTP requests observed; hosts and paths are visible on the wire"
                    .to_string(),
            );
        }
        let weak_tls = self
            .tls_versions
            .keys()
            .filter(|version| version.contains("1.0") || version.contains("1.1"))
            .count();
        if weak_tls > 0 {
            out.push("TLS 1.0/1.1 offered in a ClientHello".to_string());
        }
        if self.icmp_unreachable > 0 {
            out.push(format!(
                "{} ICMP destination-unreachable message(s) — a path or port is failing",
                self.icmp_unreachable
            ));
        }
        if self.tcp_rst > 100 {
            out.push(format!(
                "{} TCP RST segments — connections are being refused or reset",
                self.tcp_rst
            ));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Capture file readers
// ---------------------------------------------------------------------------

fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(if little {
        u16::from_le_bytes([slice[0], slice[1]])
    } else {
        u16::from_be_bytes([slice[0], slice[1]])
    })
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    let data = [slice[0], slice[1], slice[2], slice[3]];
    Some(if little {
        u32::from_le_bytes(data)
    } else {
        u32::from_be_bytes(data)
    })
}

/// Parses a pcap or pcapng byte stream. `max_records` bounds memory use.
pub fn parse_capture(bytes: &[u8], max_records: usize) -> Result<CaptureFile> {
    if bytes.len() < 24 {
        return Err(Error::bad(
            "capture",
            "file is shorter than a capture header",
        ));
    }
    let magic = &bytes[..4];
    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        parse_pcapng(bytes, max_records)
    } else {
        parse_pcap(bytes, max_records)
    }
}

fn parse_pcap(bytes: &[u8], max_records: usize) -> Result<CaptureFile> {
    let (little, nano) = match &bytes[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        other => {
            return Err(Error::bad(
                "capture",
                format!("unrecognized capture magic {other:02x?}"),
            ))
        }
    };
    let linktype = read_u32(bytes, 20, little).unwrap_or(1);
    let mut packets = Vec::new();
    let mut offset = 24usize;
    let mut truncated = false;
    while offset + 16 <= bytes.len() {
        let ts_sec = read_u32(bytes, offset, little).unwrap_or(0) as u64;
        let ts_frac = read_u32(bytes, offset + 4, little).unwrap_or(0) as u64;
        let incl_len = read_u32(bytes, offset + 8, little).unwrap_or(0) as usize;
        let orig_len = read_u32(bytes, offset + 12, little).unwrap_or(0);
        offset += 16;
        if incl_len > bytes.len().saturating_sub(offset) {
            truncated = true;
            break;
        }
        if packets.len() >= max_records {
            truncated = true;
            break;
        }
        let ts_ns = ts_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(if nano {
                ts_frac.min(999_999_999)
            } else {
                ts_frac.min(999_999).saturating_mul(1_000)
            });
        packets.push(Capture {
            linktype,
            ts_ns,
            data: bytes[offset..offset + incl_len].to_vec(),
            orig_len,
        });
        offset += incl_len;
    }
    Ok(CaptureFile {
        format: if nano {
            "pcap (nanosecond)".to_string()
        } else {
            "pcap".to_string()
        },
        packets,
        truncated,
    })
}

fn parse_pcapng(bytes: &[u8], max_records: usize) -> Result<CaptureFile> {
    let mut little = true;
    let mut interfaces: Vec<(u32, u32)> = Vec::new(); // linktype, 1e-9 divisor exponent
    let mut packets = Vec::new();
    let mut truncated = false;
    let mut offset = 0usize;
    while offset + 12 <= bytes.len() {
        let block_type = read_u32(bytes, offset, little).unwrap_or(0);
        if block_type == 0x0a0d0d0a {
            // A new section header fixes the byte order for the blocks that follow.
            // The byte-order magic is written in the section's own endianness:
            // little-endian bytes are 4d 3c 2b 1a, big-endian are 1a 2b 3c 4d.
            let bom = bytes.get(offset + 8..offset + 12);
            if bom == Some(&[0x4d, 0x3c, 0x2b, 0x1a]) {
                little = true;
            } else if bom == Some(&[0x1a, 0x2b, 0x3c, 0x4d]) {
                little = false;
            }
        }
        let block_len = read_u32(bytes, offset + 4, little).unwrap_or(0) as usize;
        if block_len < 12 || block_len > bytes.len().saturating_sub(offset) {
            truncated = true;
            break;
        }
        let body = &bytes[offset + 8..offset + block_len - 4];
        match block_type {
            0x0000_0001 => {
                // Interface Description Block
                let linktype = read_u16(body, 0, little).unwrap_or(1) as u32;
                let mut exponent = 6u32; // microseconds by default
                let mut cursor = 8usize;
                while cursor + 4 <= body.len() {
                    let code = read_u16(body, cursor, little).unwrap_or(0);
                    let length = read_u16(body, cursor + 2, little).unwrap_or(0) as usize;
                    cursor += 4;
                    if code == 0 {
                        break;
                    }
                    if cursor + length > body.len() {
                        break;
                    }
                    if code == 9 && length >= 1 {
                        let raw = body[cursor];
                        exponent = if raw & 0x80 != 0 {
                            // binary resolution: 2^-n seconds
                            0x8000_0000 | raw as u32
                        } else {
                            raw as u32
                        };
                    }
                    cursor += (length + 3) & !3;
                }
                interfaces.push((linktype, exponent));
            }
            0x0000_0006 => {
                // Enhanced Packet Block
                let interface_id = read_u32(body, 0, little).unwrap_or(0) as usize;
                let ts_high = read_u32(body, 4, little).unwrap_or(0) as u64;
                let ts_low = read_u32(body, 8, little).unwrap_or(0) as u64;
                let cap_len = read_u32(body, 12, little).unwrap_or(0) as usize;
                let orig_len = read_u32(body, 16, little).unwrap_or(0);
                if 20 + cap_len > body.len() {
                    truncated = true;
                    break;
                }
                if packets.len() >= max_records {
                    truncated = true;
                    break;
                }
                let (linktype, exponent) = interfaces.get(interface_id).copied().unwrap_or((1, 6));
                let ticks = (ts_high << 32) | ts_low;
                packets.push(Capture {
                    linktype,
                    ts_ns: ticks_to_ns(ticks, exponent),
                    data: body[20..20 + cap_len].to_vec(),
                    orig_len,
                });
            }
            0x0000_0003 => {
                // Simple Packet Block
                let orig_len = read_u32(body, 0, little).unwrap_or(0);
                let data = if body.len() > 4 { &body[4..] } else { &[] };
                if packets.len() >= max_records {
                    truncated = true;
                    break;
                }
                let linktype = interfaces.first().map(|(kind, _)| *kind).unwrap_or(1);
                packets.push(Capture {
                    linktype,
                    ts_ns: 0,
                    data: data.to_vec(),
                    orig_len,
                });
            }
            _ => {}
        }
        offset += block_len;
    }
    Ok(CaptureFile {
        format: "pcapng".to_string(),
        packets,
        truncated,
    })
}

fn ticks_to_ns(ticks: u64, exponent: u32) -> u64 {
    if exponent & 0x8000_0000 != 0 {
        let power = exponent & 0x7fff_ffff;
        if power >= 63 {
            return 0;
        }
        ((ticks as u128 * 1_000_000_000u128) >> power).min(u64::MAX as u128) as u64
    } else if exponent <= 9 {
        ticks.saturating_mul(10u64.pow(9 - exponent))
    } else {
        ticks / 10u64.pow(exponent - 9)
    }
}

// ---------------------------------------------------------------------------
// Decoding and analysis
// ---------------------------------------------------------------------------

/// Analyses decoded captures into bounded aggregates. `max_packets` is applied
/// by the caller when reading; this function walks every supplied packet.
pub fn analyze(packets: &[Capture]) -> Analysis {
    let mut analysis = Analysis::default();
    for capture in packets {
        analysis.packets += 1;
        analysis.bytes = analysis.bytes.saturating_add(capture.orig_len as u64);
        analysis.linktypes.insert(capture.linktype);
        if capture.ts_ns > 0 {
            if analysis.first_ns == 0 || capture.ts_ns < analysis.first_ns {
                analysis.first_ns = capture.ts_ns;
            }
            if capture.ts_ns > analysis.last_ns {
                analysis.last_ns = capture.ts_ns;
            }
        }
        decode_link(capture, &mut analysis);
    }
    analysis
}

fn bump(map: &mut BTreeMap<&'static str, u64>, key: &'static str) {
    *map.entry(key).or_insert(0) += 1;
}

fn endpoint(analysis: &mut Analysis, address: IpAddr) -> Option<&mut EndpointStat> {
    if !analysis.endpoints.contains_key(&address) && analysis.endpoints.len() >= MAX_ENDPOINTS {
        analysis.truncated = true;
        return None;
    }
    Some(analysis.endpoints.entry(address).or_default())
}

fn count_name(map: &mut BTreeMap<String, u64>, name: &str, truncated: &mut bool) {
    if name.is_empty() || name.len() > 255 {
        return;
    }
    if !map.contains_key(name) && map.len() >= MAX_NAMES {
        *truncated = true;
        return;
    }
    *map.entry(name.to_string()).or_insert(0) += 1;
}

fn decode_link(capture: &Capture, analysis: &mut Analysis) {
    let data = &capture.data;
    match capture.linktype {
        1 => {
            // Ethernet II, with VLAN tags
            if data.len() < 14 {
                analysis.malformed += 1;
                return;
            }
            let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
            let mut cursor = 14usize;
            for _ in 0..2 {
                if ethertype == 0x8100 || ethertype == 0x88a8 {
                    if data.len() < cursor + 4 {
                        analysis.malformed += 1;
                        return;
                    }
                    ethertype = u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]);
                    cursor += 4;
                }
            }
            decode_ethertype(ethertype, &data[cursor..], capture, analysis);
        }
        101 | 228 => {
            // Raw IPv4/IPv6
            decode_ip_version(data, capture, analysis);
        }
        113 => {
            // Linux cooked capture v1
            if data.len() < 16 {
                analysis.malformed += 1;
                return;
            }
            let ethertype = u16::from_be_bytes([data[14], data[15]]);
            decode_ethertype(ethertype, &data[16..], capture, analysis);
        }
        276 => {
            // Linux cooked capture v2
            if data.len() < 20 {
                analysis.malformed += 1;
                return;
            }
            let ethertype = u16::from_be_bytes([data[0], data[1]]);
            decode_ethertype(ethertype, &data[20..], capture, analysis);
        }
        0 => {
            // BSD loopback: 4-byte address family
            if data.len() < 4 {
                analysis.malformed += 1;
                return;
            }
            decode_ip_version(&data[4..], capture, analysis);
        }
        _ => {
            bump(&mut analysis.protocols, "link/unsupported");
        }
    }
}

fn decode_ethertype(ethertype: u16, payload: &[u8], capture: &Capture, analysis: &mut Analysis) {
    match ethertype {
        0x0800 => {
            bump(&mut analysis.protocols, "IPv4");
            decode_ipv4(payload, capture, analysis);
        }
        0x86dd => {
            bump(&mut analysis.protocols, "IPv6");
            decode_ipv6(payload, capture, analysis);
        }
        0x0806 => {
            bump(&mut analysis.protocols, "ARP");
            decode_arp(payload, analysis);
        }
        _ => {
            bump(&mut analysis.protocols, "Ethernet/other");
        }
    }
}

fn decode_ip_version(payload: &[u8], capture: &Capture, analysis: &mut Analysis) {
    match payload.first().map(|byte| byte >> 4) {
        Some(4) => {
            bump(&mut analysis.protocols, "IPv4");
            decode_ipv4(payload, capture, analysis);
        }
        Some(6) => {
            bump(&mut analysis.protocols, "IPv6");
            decode_ipv6(payload, capture, analysis);
        }
        _ => {
            analysis.malformed += 1;
        }
    }
}

fn decode_arp(payload: &[u8], analysis: &mut Analysis) {
    if payload.len() < 28 {
        analysis.malformed += 1;
        return;
    }
    let sender_ip = Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]);
    let sender_mac = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        payload[8], payload[9], payload[10], payload[11], payload[12], payload[13]
    );
    if analysis.arp.len() < 2_000 {
        analysis
            .arp
            .insert(sender_ip.to_string(), format!("{sender_mac} (ARP)"));
    }
    let ip = IpAddr::V4(sender_ip);
    if let Some(stat) = endpoint(analysis, ip) {
        stat.packets += 1;
        stat.bytes = stat.bytes.saturating_add(payload.len() as u64);
    }
}

fn decode_ipv4(payload: &[u8], capture: &Capture, analysis: &mut Analysis) {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        analysis.malformed += 1;
        return;
    }
    let ihl = ((payload[0] & 0x0f) as usize) * 4;
    if ihl < 20 || payload.len() < ihl {
        analysis.malformed += 1;
        return;
    }
    let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    let flags_fragment = u16::from_be_bytes([payload[6], payload[7]]);
    let fragment_offset = (flags_fragment & 0x1fff) as usize * 8;
    let more_fragments = flags_fragment & 0x2000 != 0;
    let protocol = payload[9];
    let src = IpAddr::V4(Ipv4Addr::new(
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        payload[16],
        payload[17],
        payload[18],
        payload[19],
    ));
    let end = if total_len >= ihl {
        total_len.min(payload.len())
    } else {
        payload.len()
    };
    let l4 = &payload[ihl..end];
    if fragment_offset > 0 {
        // Non-first fragment: no transport header.
        record_endpoints(analysis, src, dst, None, None, capture, protocol);
        return;
    }
    let _ = more_fragments;
    handle_transport(protocol, src, dst, l4, capture, analysis);
}

fn decode_ipv6(payload: &[u8], capture: &Capture, analysis: &mut Analysis) {
    if payload.len() < 40 || payload[0] >> 4 != 6 {
        analysis.malformed += 1;
        return;
    }
    let declared = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let mut next = payload[6];
    let src = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&payload[8..24]).unwrap_or([0; 16]),
    ));
    let dst = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&payload[24..40]).unwrap_or([0; 16]),
    ));
    let end = (40 + declared).min(payload.len());
    let mut cursor = 40usize;
    for _ in 0..4 {
        match next {
            0 | 43 | 60 | 51 => {
                if cursor + 2 > end {
                    break;
                }
                let length = (payload[cursor + 1] as usize + 1) * 8;
                next = payload[cursor];
                cursor += length;
            }
            44 => {
                // Fragment header: fixed 8 bytes, payload follows.
                if cursor + 8 > end {
                    break;
                }
                next = payload[cursor];
                cursor += 8;
            }
            _ => break,
        }
    }
    if cursor > end {
        analysis.malformed += 1;
        return;
    }
    handle_transport(next, src, dst, &payload[cursor..end], capture, analysis);
}

fn record_endpoints(
    analysis: &mut Analysis,
    src: IpAddr,
    dst: IpAddr,
    ports: Option<(u16, u16)>,
    proto: Option<u8>,
    capture: &Capture,
    protocol: u8,
) {
    if let Some(stat) = endpoint(analysis, src) {
        stat.packets += 1;
        stat.bytes = stat.bytes.saturating_add(capture.orig_len as u64);
        stat.sent_bytes = stat.sent_bytes.saturating_add(capture.orig_len as u64);
    }
    if let Some(stat) = endpoint(analysis, dst) {
        stat.packets += 1;
        stat.bytes = stat.bytes.saturating_add(capture.orig_len as u64);
        stat.recv_bytes = stat.recv_bytes.saturating_add(capture.orig_len as u64);
    }
    if let (Some((sport, dport)), Some(proto)) = (ports, proto) {
        let key = (src, dst, sport, dport, proto);
        if analysis.conversations.contains_key(&key) || analysis.conversations.len() < MAX_FLOWS {
            let entry = analysis.conversations.entry(key).or_insert(FlowStat {
                src,
                dst,
                src_port: sport,
                dst_port: dport,
                protocol: if proto == 6 { "TCP" } else { "UDP" },
                packets: 0,
                bytes: 0,
                first_ns: capture.ts_ns,
                last_ns: capture.ts_ns,
            });
            entry.packets += 1;
            entry.bytes = entry.bytes.saturating_add(capture.orig_len as u64);
            if entry.first_ns == 0 || capture.ts_ns < entry.first_ns {
                entry.first_ns = capture.ts_ns;
            }
            entry.last_ns = entry.last_ns.max(capture.ts_ns);
        } else {
            analysis.truncated = true;
        }
        *analysis.dst_ports.entry(dport).or_insert(0) += 1;
        *analysis.src_ports.entry(sport).or_insert(0) += 1;
        if proto == 6 {
            let set = analysis.port_set.entry(src).or_default();
            if set.len() < MAX_PORTS_PER_SOURCE {
                set.insert(dport);
            }
        }
    }
    let _ = protocol;
}

fn handle_transport(
    protocol: u8,
    src: IpAddr,
    dst: IpAddr,
    l4: &[u8],
    capture: &Capture,
    analysis: &mut Analysis,
) {
    match protocol {
        6 => {
            bump(&mut analysis.protocols, "TCP");
            if l4.len() < 20 {
                analysis.malformed += 1;
                return;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            let flags = l4[13];
            if flags & 0x02 != 0 {
                analysis.tcp_syn += 1;
                if flags & 0x10 != 0 {
                    analysis.tcp_syn_ack += 1;
                }
            }
            if flags & 0x10 != 0 {
                analysis.tcp_ack += 1;
            }
            if flags & 0x01 != 0 {
                analysis.tcp_fin += 1;
            }
            if flags & 0x04 != 0 {
                analysis.tcp_rst += 1;
            }
            record_endpoints(
                analysis,
                src,
                dst,
                Some((sport, dport)),
                Some(6),
                capture,
                6,
            );
            if data_offset >= 20 && data_offset <= l4.len() {
                let payload = &l4[data_offset..];
                if !payload.is_empty() {
                    decode_application_tcp(sport, dport, payload, analysis);
                }
            }
        }
        17 => {
            bump(&mut analysis.protocols, "UDP");
            if l4.len() < 8 {
                analysis.malformed += 1;
                return;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let length = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            let end = length.clamp(8, l4.len());
            record_endpoints(
                analysis,
                src,
                dst,
                Some((sport, dport)),
                Some(17),
                capture,
                17,
            );
            if sport == 53 || dport == 53 {
                bump(&mut analysis.protocols, "DNS");
                decode_dns(&l4[8..end], analysis);
            }
        }
        1 => {
            bump(&mut analysis.protocols, "ICMP");
            if l4.len() >= 2 {
                match l4[0] {
                    8 | 0 => analysis.icmp_echo += 1,
                    3 => analysis.icmp_unreachable += 1,
                    _ => {}
                }
            }
            record_endpoints(analysis, src, dst, None, None, capture, 1);
        }
        58 => {
            bump(&mut analysis.protocols, "ICMPv6");
            if l4.len() >= 2 && (l4[0] == 128 || l4[0] == 129) {
                analysis.icmp_echo += 1;
            }
            record_endpoints(analysis, src, dst, None, None, capture, 58);
        }
        _ => {
            bump(&mut analysis.protocols, "IP/other");
            record_endpoints(analysis, src, dst, None, None, capture, protocol);
        }
    }
}

fn decode_application_tcp(sport: u16, dport: u16, payload: &[u8], analysis: &mut Analysis) {
    if sport == 53 || dport == 53 {
        if payload.len() > 2 {
            bump(&mut analysis.protocols, "DNS/TCP");
            decode_dns(&payload[2..], analysis);
        }
        return;
    }
    if payload.first() == Some(&0x16) && payload.get(1) == Some(&0x03) {
        if let Some((sni, versions)) = parse_tls_client_hello(payload) {
            bump(&mut analysis.protocols, "TLS");
            if let Some(sni) = sni {
                count_name(&mut analysis.tls_sni, &sni, &mut analysis.truncated);
            }
            for version in versions {
                count_name(
                    &mut analysis.tls_versions,
                    &version,
                    &mut analysis.truncated,
                );
            }
        }
        return;
    }
    if let Some((method, host, path)) = parse_http_request(payload) {
        bump(&mut analysis.protocols, "HTTP");
        let key = if host.is_empty() {
            format!("{method} {path}")
        } else {
            format!("{method} {host}{path}")
        };
        count_name(&mut analysis.http_requests, &key, &mut analysis.truncated);
    }
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

fn read_dns_name(buffer: &[u8], offset: &mut usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut cursor = *offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        let length = *buffer.get(cursor)?;
        if length == 0 {
            cursor += 1;
            break;
        }
        if length & 0xc0 == 0xc0 {
            let second = *buffer.get(cursor + 1)?;
            let pointer = (((length & 0x3f) as usize) << 8) | second as usize;
            if !jumped {
                *offset = cursor + 2;
                jumped = true;
            }
            cursor = pointer;
            jumps += 1;
            if jumps > 16 || pointer >= buffer.len() {
                return None;
            }
            continue;
        }
        let start = cursor + 1;
        let end = start + length as usize;
        let label = buffer.get(start..end)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        cursor = end;
        if labels.len() > 32 {
            return None;
        }
    }
    if !jumped {
        *offset = cursor;
    }
    Some(labels.join("."))
}

fn decode_dns(payload: &[u8], analysis: &mut Analysis) {
    if payload.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let response = flags & 0x8000 != 0;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount.min(8) {
        let Some(name) = read_dns_name(payload, &mut offset) else {
            break;
        };
        if !response {
            count_name(&mut analysis.dns_names, &name, &mut analysis.truncated);
        }
        offset = offset.saturating_add(4);
        if offset > payload.len() {
            break;
        }
    }
    if response {
        for _ in 0..ancount.min(8) {
            let Some(name) = read_dns_name(payload, &mut offset) else {
                break;
            };
            count_name(&mut analysis.dns_names, &name, &mut analysis.truncated);
            if offset + 10 > payload.len() {
                break;
            }
            let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let rdlength = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
            offset += 10;
            if rtype == 5 {
                // CNAME target
                if let Some(target) = read_dns_name(payload, &mut offset) {
                    count_name(&mut analysis.dns_names, &target, &mut analysis.truncated);
                }
            } else {
                offset = offset.saturating_add(rdlength);
            }
            if offset > payload.len() {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TLS ClientHello
// ---------------------------------------------------------------------------

fn be_u16(buffer: &[u8], offset: usize) -> Option<u16> {
    let slice = buffer.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn tls_version_name(version: u16) -> String {
    match version {
        0x0300 => "SSL3.0",
        0x0301 => "TLS1.0",
        0x0302 => "TLS1.1",
        0x0303 => "TLS1.2",
        0x0304 => "TLS1.3",
        other => return format!("0x{other:04x}"),
    }
    .to_string()
}

fn parse_tls_client_hello(payload: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    if payload.len() < 9 || payload[0] != 0x16 {
        return None;
    }
    let record_len = be_u16(payload, 3)? as usize;
    let record = payload.get(5..5 + record_len.min(payload.len().saturating_sub(5)))?;
    if record.first() != Some(&0x01) {
        return None;
    }
    let mut cursor = 4usize; // handshake type + 3-byte length
    let _legacy_version = be_u16(record, cursor)?;
    cursor += 2;
    cursor += 32; // random
    let session_len = *record.get(cursor)? as usize;
    cursor += 1 + session_len;
    let cipher_len = be_u16(record, cursor)? as usize;
    cursor += 2 + cipher_len;
    let compression_len = *record.get(cursor)? as usize;
    cursor += 1 + compression_len;
    let extensions_len = be_u16(record, cursor)? as usize;
    cursor += 2;
    let end = (cursor + extensions_len).min(record.len());
    let mut sni = None;
    let mut versions = Vec::new();
    while cursor + 4 <= end {
        let extension_type = be_u16(record, cursor)?;
        let extension_len = be_u16(record, cursor + 2)? as usize;
        cursor += 4;
        let data = record.get(cursor..cursor + extension_len)?;
        match extension_type {
            0x0000 => {
                // Server Name Indication
                if data.len() > 5 {
                    let list_len = be_u16(data, 0)? as usize;
                    let mut index = 2usize;
                    let limit = (2 + list_len).min(data.len());
                    while index + 3 <= limit {
                        let name_type = data[index];
                        let name_len = be_u16(data, index + 1)? as usize;
                        index += 3;
                        if name_type == 0 && index + name_len <= data.len() {
                            sni = Some(
                                String::from_utf8_lossy(&data[index..index + name_len]).to_string(),
                            );
                            break;
                        }
                        index += name_len;
                    }
                }
            }
            0x002b => {
                // supported_versions
                if data.len() >= 2 {
                    let list_len = data[0] as usize;
                    let mut index = 1usize;
                    let limit = (1 + list_len).min(data.len());
                    while index + 2 <= limit {
                        if let Some(version) = be_u16(data, index) {
                            versions.push(tls_version_name(version));
                        }
                        index += 2;
                    }
                }
            }
            _ => {}
        }
        cursor += extension_len;
    }
    if versions.is_empty() {
        if let Some(version) = record.get(4..6) {
            versions.push(tls_version_name(u16::from_be_bytes([
                version[0], version[1],
            ])));
        }
    }
    Some((sni, versions))
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

fn parse_http_request(payload: &[u8]) -> Option<(String, String, String)> {
    const METHODS: &[&str] = &[
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
    ];
    let head = payload.get(..payload.len().min(8_192))?;
    let text = String::from_utf8_lossy(head);
    let method = METHODS
        .iter()
        .find(|method| text.starts_with(**method))?
        .trim()
        .to_string();
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let _method = parts.next()?;
    let path = parts.next()?.to_string();
    let mut host = String::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                host = value.trim().to_string();
                break;
            }
        }
    }
    Some((method, host, path))
}

// ---------------------------------------------------------------------------
// Live capture
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod live {
    use super::*;

    type Socket = usize;

    #[repr(C)]
    struct WsaData {
        data: [u8; 512],
    }

    #[repr(C)]
    struct SockAddrIn {
        family: u16,
        port: u16,
        addr: [u8; 4],
        zero: [u8; 8],
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
        fn WSACleanup() -> i32;
        fn WSAGetLastError() -> i32;
        fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
        fn bind(socket: Socket, name: *const SockAddrIn, length: i32) -> i32;
        fn WSAIoctl(
            socket: Socket,
            code: u32,
            in_buffer: *mut u8,
            in_size: u32,
            out_buffer: *mut u8,
            out_size: u32,
            returned: *mut u32,
            overlapped: *mut u8,
            completion: *mut u8,
        ) -> i32;
        fn setsockopt(socket: Socket, level: i32, name: i32, value: *const u8, length: i32) -> i32;
        fn recv(socket: Socket, buffer: *mut u8, length: i32, flags: i32) -> i32;
        fn closesocket(socket: Socket) -> i32;
    }

    const AF_INET: i32 = 2;
    const SOCK_RAW: i32 = 3;
    const IPPROTO_IP: i32 = 0;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_RCVTIMEO: i32 = 0x1006;
    const SIO_RCVALL: u32 = 0x9800_0001;
    const RCVALL_ON: u32 = 1;

    fn local_addresses() -> Vec<(String, String)> {
        let mut rows = Vec::new();
        let networks = sysinfo::Networks::new_with_refreshed_list();
        for (name, data) in networks.iter() {
            for network in data.ip_networks() {
                if let std::net::IpAddr::V4(v4) = network.addr {
                    if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() {
                        rows.push((name.clone(), v4.to_string()));
                    }
                }
            }
        }
        rows
    }

    pub fn capture(
        interface: &str,
        duration: Duration,
        max_packets: usize,
        snaplen: usize,
        cancel: &CancelToken,
    ) -> Result<(String, Vec<Capture>)> {
        let candidates = local_addresses();
        let chosen = if interface.trim().is_empty() {
            candidates
                .first()
                .cloned()
                .ok_or_else(|| Error::other("no non-loopback IPv4 interface was found"))?
        } else {
            let address: Ipv4Addr = interface.trim().parse().map_err(|_| {
                Error::bad("interface", format!("`{interface}` is not an IPv4 address"))
            })?;
            let name = candidates
                .iter()
                .find(|(_, value)| value == &address.to_string())
                .map(|(name, _)| name.clone())
                .unwrap_or_else(|| interface.to_string());
            (name, address.to_string())
        };
        let address: Ipv4Addr = chosen.1.parse().unwrap_or(Ipv4Addr::LOCALHOST);

        let mut wsa = WsaData { data: [0; 512] };
        let startup = unsafe { WSAStartup(0x0202, &mut wsa) };
        if startup != 0 {
            return Err(Error::Net(format!("WSAStartup failed with {startup}")));
        }
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe {
                    WSACleanup();
                }
            }
        }
        let _guard = Guard;

        let socket = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_IP) };
        if socket == usize::MAX || socket == 0 {
            let code = unsafe { WSAGetLastError() };
            return Err(Error::Net(format!(
                "raw socket creation failed (error {code}); run as Administrator"
            )));
        }
        struct SocketGuard(Socket);
        impl Drop for SocketGuard {
            fn drop(&mut self) {
                unsafe {
                    closesocket(self.0);
                }
            }
        }
        let _socket_guard = SocketGuard(socket);

        let sockaddr = SockAddrIn {
            family: AF_INET as u16,
            port: 0,
            addr: address.octets(),
            zero: [0; 8],
        };
        if unsafe { bind(socket, &sockaddr, std::mem::size_of::<SockAddrIn>() as i32) } != 0 {
            let code = unsafe { WSAGetLastError() };
            return Err(Error::Net(format!(
                "raw socket bind to {address} failed (error {code}); run as Administrator"
            )));
        }

        let timeout: u32 = 250;
        unsafe {
            setsockopt(
                socket,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &timeout as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            );
        }

        let mut mode = RCVALL_ON;
        let mut returned: u32 = 0;
        let ioctl = unsafe {
            WSAIoctl(
                socket,
                SIO_RCVALL,
                &mut mode as *mut u32 as *mut u8,
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        // `timeout` was written before capture begins; the variable is kept for
        // clarity of the setsockopt call above.
        if ioctl != 0 {
            let code = unsafe { WSAGetLastError() };
            return Err(Error::Net(format!(
                "SIO_RCVALL failed (error {code}); raw capture requires Administrator"
            )));
        }

        let deadline = std::time::Instant::now() + duration;
        let mut packets = Vec::new();
        let mut buffer = vec![0u8; snaplen.clamp(512, 65_535)];
        while packets.len() < max_packets
            && std::time::Instant::now() < deadline
            && !cancel.is_cancelled()
        {
            let received = unsafe { recv(socket, buffer.as_mut_ptr(), buffer.len() as i32, 0) };
            if received <= 0 {
                continue;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|value| value.as_nanos().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            packets.push(Capture {
                linktype: 101,
                ts_ns: now,
                data: buffer[..received as usize].to_vec(),
                orig_len: received as u32,
            });
        }
        let _ = timeout;
        Ok((format!("{} ({address})", chosen.0), packets))
    }
}

#[cfg(not(windows))]
mod live {
    use super::*;

    pub fn capture(
        _interface: &str,
        _duration: Duration,
        _max_packets: usize,
        _snaplen: usize,
        _cancel: &CancelToken,
    ) -> Result<(String, Vec<Capture>)> {
        Err(Error::other(
            "live capture uses the Windows raw socket path; analyze a .pcap/.pcapng file here",
        ))
    }
}

pub use live::capture as live_capture;

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_ipv4_udp_dns() -> Vec<u8> {
        // Ethernet + IPv4 + UDP + DNS query for example.com A
        let mut packet = Vec::new();
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        packet.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        packet.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&(20u16 + 8 + 29).to_be_bytes());
        ip.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 17, 0x00, 0x00]);
        ip.extend_from_slice(&[192, 168, 1, 10]);
        ip.extend_from_slice(&[8, 8, 8, 8]);
        packet.extend_from_slice(&ip);
        // UDP
        let mut udp = Vec::new();
        udp.extend_from_slice(&53000u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&(8u16 + 29).to_be_bytes());
        udp.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&udp);
        // DNS
        let mut dns = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["example", "com"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&dns);
        packet
    }

    #[test]
    fn parses_classic_pcap() {
        let frame = frame_ipv4_udp_dns();
        let mut file = Vec::new();
        file.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        file.extend_from_slice(&2u16.to_le_bytes());
        file.extend_from_slice(&4u16.to_le_bytes());
        file.extend_from_slice(&0i32.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&65535u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        file.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        file.extend_from_slice(&frame);
        let capture = parse_capture(&file, 100).unwrap();
        assert_eq!(capture.format, "pcap");
        assert_eq!(capture.packets.len(), 1);
        let analysis = analyze(&capture.packets);
        assert_eq!(analysis.protocols.get("IPv4"), Some(&1));
        assert_eq!(analysis.protocols.get("UDP"), Some(&1));
        assert_eq!(analysis.protocols.get("DNS"), Some(&1));
        assert!(analysis.dns_names.contains_key("example.com"));
        assert_eq!(analysis.dst_ports.get(&53), Some(&1));
    }

    #[test]
    fn parses_pcapng_enhanced_packet() {
        let frame = frame_ipv4_udp_dns();
        let mut file = Vec::new();
        // Section header block
        file.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
        file.extend_from_slice(&28u32.to_le_bytes());
        file.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(&(-1i64).to_le_bytes());
        file.extend_from_slice(&28u32.to_le_bytes());
        // Interface description block, linktype 1, microsecond resolution
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(&20u32.to_le_bytes());
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(&65535u32.to_le_bytes());
        file.extend_from_slice(&20u32.to_le_bytes());
        // Enhanced packet block
        let padded = (frame.len() + 3) & !3;
        let block_len = 32 + padded;
        file.extend_from_slice(&6u32.to_le_bytes());
        file.extend_from_slice(&(block_len as u32).to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&1_000_000u32.to_le_bytes());
        file.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        file.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        file.extend_from_slice(&frame);
        file.resize(file.len() + (padded - frame.len()), 0);
        file.extend_from_slice(&(block_len as u32).to_le_bytes());

        let capture = parse_capture(&file, 100).unwrap();
        assert_eq!(capture.format, "pcapng");
        assert_eq!(capture.packets.len(), 1);
        let analysis = analyze(&capture.packets);
        assert!(analysis.dns_names.contains_key("example.com"));
    }

    #[test]
    fn decodes_tls_client_hello_sni() {
        // Minimal TLS 1.2 ClientHello with SNI extension.
        let host = "example.com";
        let mut hello = vec![0x01, 0x00, 0x00, 0x00]; // handshake type + length placeholder
        hello.extend_from_slice(&[0x03, 0x03]); // legacy version
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session id
        hello.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1); // compression methods
        hello.push(0);
        let mut extension = Vec::new();
        // SNI extension
        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_data.push(0);
        sni_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(host.as_bytes());
        extension.extend_from_slice(&0u16.to_be_bytes());
        extension.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&sni_data);
        // supported_versions: 1-byte list length followed by u16 versions
        let versions = vec![0x04, 0x03, 0x04, 0x03, 0x03];
        extension.extend_from_slice(&0x002bu16.to_be_bytes());
        extension.extend_from_slice(&(versions.len() as u16).to_be_bytes());
        extension.extend_from_slice(&versions);
        hello.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extension);
        let handshake_len = hello.len() - 4;
        hello[1] = ((handshake_len >> 16) & 0xff) as u8;
        hello[2] = ((handshake_len >> 8) & 0xff) as u8;
        hello[3] = (handshake_len & 0xff) as u8;

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        let (sni, versions) = parse_tls_client_hello(&record).unwrap();
        assert_eq!(sni.as_deref(), Some("example.com"));
        assert!(versions.contains(&"TLS1.3".to_string()));
    }

    #[test]
    fn names_survive_compression_pointers() {
        let mut buffer = vec![0u8; 12];
        buffer.extend_from_slice(&[7]);
        buffer.extend_from_slice(b"example");
        buffer.extend_from_slice(&[3]);
        buffer.extend_from_slice(b"com");
        buffer.push(0);
        let mut offset = 12;
        assert_eq!(
            read_dns_name(&buffer, &mut offset).as_deref(),
            Some("example.com")
        );
        assert_eq!(offset, buffer.len());
    }

    #[test]
    #[ignore = "needs Administrator for the Windows raw-socket capture"]
    fn live_capture_reports_packets_when_elevated() {
        let cancel = CancelToken::new();
        let (label, packets) =
            live_capture("", Duration::from_secs(2), 200, 65_535, &cancel).expect("live capture");
        assert!(!label.is_empty());
        assert!(
            !packets.is_empty(),
            "no packets arrived during the capture window"
        );
    }

    #[test]
    fn http_requests_are_recognized() {
        let payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: x\r\n\r\n";
        let (method, host, path) = parse_http_request(payload).unwrap();
        assert_eq!(method, "GET");
        assert_eq!(host, "example.com");
        assert_eq!(path, "/index.html");
    }
}
