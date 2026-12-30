//! Packet capture analysis: reads `.pcap`/`.pcapng` files or captures live IPv4
//! traffic through a Windows raw socket and reports protocol mix, conversations,
//! top talkers/ports, DNS/TLS/HTTP observations and traffic indicators.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::net::pcap::{self, Analysis};
use crate::net::scan;
use crate::utils::fmt_bytes;

const MAX_CAPTURE_BYTES: u64 = 256 * 1024 * 1024;

const PCAP_PARAMS: [ParamSpec; 7] = [
    ParamSpec {
        key: "source",
        label: "Source",
        kind: ParamKind::Choice(&["file", "live"]),
        default: "file",
        help: "Read a capture file or capture live IPv4 traffic (live is Windows-only and needs Administrator).",
    },
    ParamSpec {
        key: "path",
        label: "Capture file",
        kind: ParamKind::Text,
        default: "",
        help: "Path to a .pcap or .pcapng file when source=file.",
    },
    ParamSpec {
        key: "interface",
        label: "Interface (live)",
        kind: ParamKind::Text,
        default: "",
        help: "Local IPv4 address to capture on; empty picks the first non-loopback adapter.",
    },
    ParamSpec {
        key: "duration_secs",
        label: "Live duration (s)",
        kind: ParamKind::Number,
        default: "5",
        help: "Live capture window (1-300).",
    },
    ParamSpec {
        key: "max_packets",
        label: "Packet budget",
        kind: ParamKind::Number,
        default: "50000",
        help: "Maximum packets read or captured (100-500000).",
    },
    ParamSpec {
        key: "snaplen",
        label: "Snap length",
        kind: ParamKind::Number,
        default: "65535",
        help: "Bytes retained per live packet (512-65535).",
    },
    ParamSpec {
        key: "top",
        label: "Top rows",
        kind: ParamKind::Number,
        default: "10",
        help: "How many talkers, conversations, ports and names to display (1-30).",
    },
];

const PCAP_META: ModuleMeta = ModuleMeta {
    id: "network.pcap",
    name: "Packet capture analysis",
    category: Category::Analysis,
    summary: "Wireshark-style pcap/pcapng analysis or live IPv4 capture: protocols, conversations, top talkers and ports, DNS, TLS SNI, HTTP and traffic indicators.",
    params: &PCAP_PARAMS,
};

fn timestamp(ns: u64) -> String {
    if ns == 0 {
        return "-".to_string();
    }
    let seconds = (ns / 1_000_000_000) as i64;
    let nanos = (ns % 1_000_000_000) as u32;
    chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, nanos)
        .map(|value| value.format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn push_name_rows(
    out: &mut ModuleOutput,
    label: &str,
    rows: &std::collections::BTreeMap<String, u64>,
    limit: usize,
) {
    let mut values: Vec<(&String, &u64)> = rows.iter().collect();
    values.sort_by(|a, b| b.1.cmp(a.1));
    for (name, count) in values.into_iter().take(limit) {
        out.push(Finding::info(format!("{label} {name}"), count.to_string()));
    }
}

fn render(
    out: &mut ModuleOutput,
    data: &mut serde_json::Map<String, serde_json::Value>,
    analysis: &Analysis,
    top: usize,
    source: &str,
    format: &str,
    truncated: bool,
) {
    out.push(Finding::info(
        "capture",
        format!(
            "{source} · {format} · {} packet(s) · {} · {} to {}",
            analysis.packets,
            fmt_bytes(analysis.bytes),
            timestamp(analysis.first_ns),
            timestamp(analysis.last_ns)
        ),
    ));
    if truncated {
        out.push(Finding::warn(
            "capture budget",
            "the packet or table budget was reached; remaining records were skipped",
        ));
    }
    if analysis.packets == 0 {
        out.push(Finding::warn(
            "packets",
            "the capture contains no decodable packets",
        ));
        return;
    }
    out.push(Finding::info(
        "time span",
        format!("{:.3} s", analysis.span_seconds()),
    ));
    if analysis.malformed > 0 {
        out.push(Finding::warn(
            "malformed",
            format!(
                "{} packet(s) had a truncated or unsupported header",
                analysis.malformed
            ),
        ));
    }

    let mut protocols: Vec<(&str, u64)> = analysis
        .protocols
        .iter()
        .map(|(name, count)| (*name, *count))
        .collect();
    protocols.sort_by(|a, b| b.1.cmp(&a.1));
    out.push(Finding::info(
        "protocols",
        protocols
            .iter()
            .take(top.max(6))
            .map(|(name, count)| format!("{name} {count}"))
            .collect::<Vec<_>>()
            .join(" · "),
    ));
    data.insert(
        "protocols".to_string(),
        json!(protocols
            .iter()
            .map(|(name, count)| json!({"protocol": name, "packets": count}))
            .collect::<Vec<_>>()),
    );

    for (address, stat) in analysis.top_talkers(top) {
        out.push(Finding::info(
            format!("talker {address}"),
            format!(
                "{} packets · {} (sent {} / received {})",
                stat.packets,
                fmt_bytes(stat.bytes),
                fmt_bytes(stat.sent_bytes),
                fmt_bytes(stat.recv_bytes)
            ),
        ));
    }

    let flows = analysis.top_flows(top);
    for flow in flows.iter() {
        out.push(Finding::info(
            format!(
                "{} {}:{} → {}:{}",
                flow.protocol, flow.src, flow.src_port, flow.dst, flow.dst_port
            ),
            format!("{} packets · {}", flow.packets, fmt_bytes(flow.bytes)),
        ));
    }
    data.insert(
        "conversations".to_string(),
        json!(flows
            .iter()
            .map(|flow| json!({
                "protocol": flow.protocol,
                "src": flow.src.to_string(),
                "src_port": flow.src_port,
                "dst": flow.dst.to_string(),
                "dst_port": flow.dst_port,
                "packets": flow.packets,
                "bytes": flow.bytes,
            }))
            .collect::<Vec<_>>()),
    );

    let mut ports: Vec<(&u16, &u64)> = analysis.dst_ports.iter().collect();
    ports.sort_by(|a, b| b.1.cmp(a.1));
    for (port, count) in ports.iter().take(top) {
        out.push(Finding::info(
            format!("dst port {port} ({})", scan::service_name(**port)),
            format!("{count} packet(s)"),
        ));
    }
    data.insert(
        "destination_ports".to_string(),
        json!(ports
            .iter()
            .take(top)
            .map(|(port, count)| json!({
                "port": port,
                "service": scan::service_name(**port),
                "packets": count,
            }))
            .collect::<Vec<_>>()),
    );

    push_name_rows(out, "dns", &analysis.dns_names, top);
    push_name_rows(out, "tls sni", &analysis.tls_sni, top);
    push_name_rows(out, "tls version", &analysis.tls_versions, top);
    push_name_rows(out, "http", &analysis.http_requests, top);
    data.insert(
        "dns_names".to_string(),
        json!(analysis
            .dns_names
            .iter()
            .map(|(name, count)| json!({"name": name, "count": count}))
            .collect::<Vec<_>>()),
    );
    data.insert(
        "tls_sni".to_string(),
        json!(analysis
            .tls_sni
            .iter()
            .map(|(name, count)| json!({"name": name, "count": count}))
            .collect::<Vec<_>>()),
    );
    data.insert(
        "tls_versions".to_string(),
        json!(analysis
            .tls_versions
            .iter()
            .map(|(name, count)| json!({"version": name, "count": count}))
            .collect::<Vec<_>>()),
    );
    data.insert(
        "http_requests".to_string(),
        json!(analysis
            .http_requests
            .iter()
            .map(|(request, count)| json!({"request": request, "count": count}))
            .collect::<Vec<_>>()),
    );
    data.insert(
        "arp".to_string(),
        json!(analysis
            .arp
            .iter()
            .map(|(address, mac)| json!({"ip": address, "mac": mac}))
            .collect::<Vec<_>>()),
    );

    out.push(Finding::info(
        "tcp flags",
        format!(
            "SYN {} · SYN/ACK {} · ACK {} · FIN {} · RST {}",
            analysis.tcp_syn,
            analysis.tcp_syn_ack,
            analysis.tcp_ack,
            analysis.tcp_fin,
            analysis.tcp_rst
        ),
    ));
    if analysis.icmp_echo > 0 || analysis.icmp_unreachable > 0 {
        out.push(Finding::info(
            "icmp",
            format!(
                "{} echo · {} unreachable",
                analysis.icmp_echo, analysis.icmp_unreachable
            ),
        ));
    }
    for (address, mac) in analysis.arp.iter().take(top) {
        out.push(Finding::info(format!("arp {address}"), mac.clone()));
    }

    let indicators = analysis.indicators();
    for indicator in indicators.iter() {
        out.push(Finding::warn("indicator", indicator.clone()));
    }
    data.insert("indicators".to_string(), json!(indicators));
    data.insert(
        "summary".to_string(),
        json!({
            "packets": analysis.packets,
            "bytes": analysis.bytes,
            "span_seconds": analysis.span_seconds(),
            "first": timestamp(analysis.first_ns),
            "last": timestamp(analysis.last_ns),
            "tcp_syn": analysis.tcp_syn,
            "tcp_syn_ack": analysis.tcp_syn_ack,
            "tcp_rst": analysis.tcp_rst,
            "malformed": analysis.malformed,
        }),
    );
}

pub struct PacketCapture;

#[async_trait]
impl Module for PacketCapture {
    fn meta(&self) -> &'static ModuleMeta {
        &PCAP_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let source = params.opt("source").unwrap_or("file");
        let max_packets = params.u64_or("max_packets", 50_000).clamp(100, 500_000) as usize;
        let snaplen = params.u64_or("snaplen", 65_535).clamp(512, 65_535) as usize;
        let top = params.u64_or("top", 10).clamp(1, 30) as usize;
        let mut out = ModuleOutput::new();
        let mut data = serde_json::Map::new();

        let (label, format, packets, truncated) = match source {
            "live" => {
                let interface = params.opt("interface").unwrap_or("").to_string();
                let duration = Duration::from_secs(params.u64_or("duration_secs", 5).clamp(1, 300));
                ctx.info(format!(
                    "capturing live IPv4 traffic for {duration:?} on {}",
                    if interface.is_empty() {
                        "the first non-loopback adapter"
                    } else {
                        interface.as_str()
                    }
                ));
                let cancel = ctx.cancel_token();
                let handle = tokio::task::spawn_blocking(move || {
                    pcap::live_capture(&interface, duration, max_packets, snaplen, &cancel)
                });
                let (label, packets) = handle
                    .await
                    .map_err(|err| Error::other(format!("capture task failed: {err}")))??;
                (label, "live raw IPv4".to_string(), packets, false)
            }
            "file" => {
                let path = params.str("path")?.to_string();
                let meta = std::fs::metadata(&path)
                    .map_err(|err| Error::bad("path", format!("could not read `{path}`: {err}")))?;
                if !meta.is_file() {
                    return Err(Error::bad("path", format!("`{path}` is not a file")));
                }
                if meta.len() > MAX_CAPTURE_BYTES {
                    return Err(Error::bad(
                        "path",
                        format!(
                            "capture is {}; the limit is {}",
                            fmt_bytes(meta.len()),
                            fmt_bytes(MAX_CAPTURE_BYTES)
                        ),
                    ));
                }
                ctx.info(format!(
                    "reading {} ({})",
                    Path::new(&path).display(),
                    fmt_bytes(meta.len())
                ));
                let path_clone = path.clone();
                let handle = tokio::task::spawn_blocking(move || {
                    let bytes = std::fs::read(&path_clone)
                        .map_err(|err| Error::bad("path", format!("read failed: {err}")))?;
                    pcap::parse_capture(&bytes, max_packets)
                });
                let capture = handle
                    .await
                    .map_err(|err| Error::other(format!("capture task failed: {err}")))??;
                let label = path.clone();
                (label, capture.format, capture.packets, capture.truncated)
            }
            other => {
                return Err(Error::bad(
                    "source",
                    format!("`{other}` must be `file` or `live`"),
                ))
            }
        };

        let analysis = pcap::analyze(&packets);
        render(
            &mut out, &mut data, &analysis, top, &label, &format, truncated,
        );
        out.note(
            "TLS SNI is read from a ClientHello contained in one TCP segment; a segmented hello may be missed. DNS answers are sampled, not validated.",
        );
        data.insert("source".to_string(), json!(label));
        data.insert("format".to_string(), json!(format));
        Ok(out.with_data(serde_json::Value::Object(data)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_renderable() {
        assert_eq!(timestamp(0), "-");
        assert!(timestamp(1_700_000_000_000_000_000).contains("UTC"));
    }

    #[test]
    fn service_names_are_used_for_ports() {
        assert_eq!(scan::service_name(443), "https");
    }
}
