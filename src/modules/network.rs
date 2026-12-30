//! Network modules: interfaces, connectivity, DNS and scoped port inventory.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use sysinfo::Networks;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::net::{dns, scan};
use crate::utils::{fmt_bytes, fmt_duration};

static IFACE_META: ModuleMeta = ModuleMeta {
    id: "network.interfaces",
    name: "Interface inventory",
    category: Category::Network,
    summary: "Names, MAC addresses, IP prefixes and traffic counters for every interface.",
    params: &[],
};

static CONNECTIVITY_PARAMS: [ParamSpec; 3] = [
    ParamSpec {
        key: "host",
        label: "Host",
        kind: ParamKind::Text,
        default: "1.1.1.1",
        help: "Single endpoint reachability target (no scanning).",
    },
    ParamSpec {
        key: "port",
        label: "Port",
        kind: ParamKind::Number,
        default: "443",
        help: "TCP port used for the reachability check.",
    },
    ParamSpec {
        key: "count",
        label: "Attempts",
        kind: ParamKind::Number,
        default: "4",
        help: "Bounded repeats (1-10) used to compute round-trip statistics.",
    },
];

static CONNECTIVITY_META: ModuleMeta = ModuleMeta {
    id: "network.connectivity",
    name: "Connectivity test",
    category: Category::Network,
    summary: "DNS resolution timing and TCP round-trip statistics for one endpoint.",
    params: &CONNECTIVITY_PARAMS,
};

static DNS_PARAMS: [ParamSpec; 4] = [
    ParamSpec {
        key: "name",
        label: "Name",
        kind: ParamKind::Text,
        default: "example.com",
        help: "Record name; for PTR enter an IP address instead.",
    },
    ParamSpec {
        key: "record",
        label: "Record type",
        kind: ParamKind::Choice(&["A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR"]),
        default: "A",
        help: "DNS record type to query.",
    },
    ParamSpec {
        key: "resolver",
        label: "Resolver",
        kind: ParamKind::Text,
        default: "",
        help: "Optional resolver IP; empty uses the system resolver (or the fallback).",
    },
 ParamSpec {
 key: "transport",
 label: "Transport",
 kind: ParamKind::Choice(&["UDP", "DoT", "DoH"]),
 default: "UDP",
 help: "UDP sends EDNS(0)-enabled plain DNS; DoT uses TLS on port 853; DoH uses an authenticated POST to /dns-query on port 443. Both encrypted transports validate the resolver certificate.",
 },
];

static DNS_META: ModuleMeta = ModuleMeta {
    id: "network.dns",
    name: "DNS diagnostics",
    category: Category::Network,
    summary: "Native DNS with EDNS(0), authenticated DNS-over-TLS/HTTPS, wire-format parsing, TTLs and resolver latency.",
    params: &DNS_PARAMS,
};

static SCAN_PARAMS: [ParamSpec; 4] = [
    ParamSpec {
        key: "target",
        label: "Target",
        kind: ParamKind::Text,
        default: "127.0.0.1",
        help: "Host or IP. Non-loopback targets must be listed in the authorized scope.",
    },
    ParamSpec {
        key: "ports",
        label: "Ports",
        kind: ParamKind::Text,
        default: "22,80,443,8080",
        help: "Comma separated ports and ranges, e.g. 22,80,8000-8010.",
    },
    ParamSpec {
        key: "timeout_ms",
        label: "Timeout (ms)",
        kind: ParamKind::Number,
        default: "1200",
        help: "Per-port connect timeout; clamped by the settings budget.",
    },
    ParamSpec {
        key: "concurrency",
        label: "Concurrency",
        kind: ParamKind::Number,
        default: "24",
        help: "Simultaneous connections; clamped by the settings budget.",
    },
];

static SCAN_META: ModuleMeta = ModuleMeta {
    id: "network.port_scan",
    name: "Port inventory",
    category: Category::Network,
    summary: "Bounded TCP connect inventory with service hints and banners, enforced scope.",
    params: &SCAN_PARAMS,
};

pub struct Interfaces;

#[async_trait]
impl Module for Interfaces {
    fn meta(&self) -> &'static ModuleMeta {
        &IFACE_META
    }

    async fn run(&self, ctx: &ModuleContext, _params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let mut networks = Networks::new_with_refreshed_list();
        networks.refresh(true);

        let mut out = ModuleOutput::new();
        let mut rows = Vec::new();
        let mut total_rx = 0u64;
        let mut total_tx = 0u64;

        for (name, data) in networks.iter() {
            let addresses: Vec<String> = data
                .ip_networks()
                .iter()
                .map(|network| format!("{}/{}", network.addr, network.prefix))
                .collect();
            total_rx = total_rx.saturating_add(data.total_received());
            total_tx = total_tx.saturating_add(data.total_transmitted());
            out.push(Finding::info(
                name,
                format!(
                    "mac {} / {} / rx {} tx {} / {} in, {} out",
                    data.mac_address(),
                    if addresses.is_empty() {
                        "no address".to_string()
                    } else {
                        addresses.join(", ")
                    },
                    fmt_bytes(data.total_received()),
                    fmt_bytes(data.total_transmitted()),
                    data.packets_received(),
                    data.packets_transmitted(),
                ),
            ));
            rows.push(json!({
                "name": name,
                "mac": data.mac_address().to_string(),
                "addresses": addresses,
                "rx_bytes": data.total_received(),
                "tx_bytes": data.total_transmitted(),
            }));
        }

        out.push(Finding::info("interfaces", networks.len().to_string()));
        out.push(Finding::info(
            "aggregate traffic",
            format!("rx {} / tx {}", fmt_bytes(total_rx), fmt_bytes(total_tx)),
        ));

        if networks.iter().next().is_none() {
            out.note("no interfaces were reported by the operating system");
        }

        Ok(out.with_data(json!({"interfaces": rows, "rx_bytes": total_rx, "tx_bytes": total_tx})))
    }
}

pub struct Connectivity;

#[async_trait]
impl Module for Connectivity {
    fn meta(&self) -> &'static ModuleMeta {
        &CONNECTIVITY_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let cfg = ctx.config();
        let host = params.opt("host").unwrap_or("1.1.1.1").to_string();
        let port: u16 = match params.opt("port") {
            Some(_) => params.u16v("port")?,
            None => 443,
        };
        let attempts = params.u64_or("count", 4).clamp(1, 10) as usize;

        let resolve_start = Instant::now();
        let auth = ctx.authorize(&host)?;
        let addresses: Vec<SocketAddr> = auth.socket_addrs(port);
        let resolve_time = resolve_start.elapsed();
        let Some(address) = addresses.first().copied() else {
            return Err(Error::Net(format!("`{host}` has no authorized addresses")));
        };

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "resolution",
            format!(
                "{} → {} ({} addresses, {})",
                host,
                address.ip(),
                addresses.len(),
                fmt_duration(resolve_time)
            ),
        ));

        let timeout = Duration::from_millis(cfg.connect_timeout_ms);
        let mut samples: Vec<f64> = Vec::new();
        let mut failures = 0u32;
        let mut timeouts = 0u32;
        let mut last_error: Option<String> = None;

        for attempt in 0..attempts {
            ctx.check()?;
            let start = Instant::now();
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(address)).await {
                Ok(Ok(_)) => samples.push(start.elapsed().as_secs_f64() * 1000.0),
                Ok(Err(err)) => {
                    failures += 1;
                    last_error = Some(err.to_string());
                }
                Err(_) => timeouts += 1,
            }
            ctx.progress(attempt as u32 + 1, attempts as u32);
            if attempt + 1 < attempts {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }

        let reached = samples.len();
        out.push(if reached == attempts {
            Finding::ok(
                "reachability",
                format!("{reached}/{attempts} attempts succeeded"),
            )
        } else if reached > 0 {
            Finding::warn(
                "reachability",
                format!("{reached}/{attempts} attempts succeeded"),
            )
        } else {
            Finding::high("reachability", format!("0/{attempts} attempts succeeded"))
        });

        if !samples.is_empty() {
            let min = samples.iter().cloned().fold(f64::INFINITY, f64::min);
            let max = samples.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
            let avg = samples.iter().sum::<f64>() / samples.len() as f64;
            out.push(Finding::info(
                "round trip",
                format!("min {min:.1} ms / avg {avg:.1} ms / max {max:.1} ms"),
            ));
        }
        if failures > 0 || timeouts > 0 {
            out.push(Finding::warn(
                "failures",
                format!(
                    "{failures} refused, {timeouts} timed out{}",
                    last_error
                        .map(|err| format!(" — last error: {err}"))
                        .unwrap_or_default()
                ),
            ));
        }

        out.note("single-endpoint diagnostic; no port sweep is performed by this module");
        Ok(out.with_data(json!({
            "host": host,
            "port": port,
            "resolved": address.to_string(),
            "resolve_ms": resolve_time.as_secs_f64() * 1000.0,
            "samples_ms": samples,
            "failures": failures,
            "timeouts": timeouts,
        })))
    }
}

pub struct DnsLookup;

#[async_trait]
impl Module for DnsLookup {
    fn meta(&self) -> &'static ModuleMeta {
        &DNS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let cfg = ctx.config();
        let name = params.opt("name").unwrap_or("example.com").to_string();
        let record_text = params.opt("record").unwrap_or("A");
        let record_type = dns::qtype_from_str(record_text)
            .ok_or_else(|| Error::bad("record", format!("`{record_text}` is not supported")))?;
        let transport_text = params.opt("transport").unwrap_or("UDP");
        let transport = match transport_text {
            "DoT" => 1u8,
            "DoH" => 2u8,
            "UDP" => 0u8,
            other => {
                return Err(Error::bad(
                    "transport",
                    format!("`{other}` is not a supported DNS transport"),
                ))
            }
        };

        let query_name = if record_type == dns::TYPE_PTR {
            dns::reverse_name(&name)
                .ok_or_else(|| Error::bad("name", "PTR queries need an IP address"))?
        } else {
            name.clone()
        };
        if record_type == dns::TYPE_PTR {
            ctx.authorize(&name)?;
        } else {
            ctx.authorize_name(&query_name)?;
        }

        let mut note_resolver = String::new();
        let resolver = match params.opt("resolver") {
            Some(custom) => {
                ctx.authorize(custom)?;
                custom.parse().map_err(|_| {
                    Error::bad("resolver", format!("`{custom}` is not an IP address"))
                })?
            }
            None => {
                let configured = cfg
                    .dns_resolver
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                if let Some(configured) = configured {
                    note_resolver = format!("{configured} (settings)");
                    configured.parse().map_err(|_| {
                        Error::bad("resolver", "settings hold an invalid resolver IP")
                    })?
                } else {
                    let (servers, from_system) = dns::system_resolvers();
                    note_resolver = if from_system {
                        format!("{} (system)", servers[0])
                    } else {
                        format!(
                            "{} (fallback; system resolver config unreadable)",
                            servers[0]
                        )
                    };
                    servers[0]
                }
            }
        };

        ctx.info(format!(
            "querying {} {} via {} ({})",
            record_text.to_ascii_uppercase(),
            query_name,
            resolver,
            match transport {
                1 => "DoT",
                2 => "DoH",
                _ => "UDP/EDNS(0)",
            }
        ));

        let timeout = Duration::from_millis(cfg.connect_timeout_ms.max(1500));
        let (records, elapsed) = match transport {
            1 => dns::query_tls(resolver, &query_name, record_type, timeout).await?,
            2 => dns::query_https(resolver, &query_name, record_type, timeout).await?,
            _ => dns::query(resolver, &query_name, record_type, timeout).await?,
        };
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "query",
            format!(
                "{} {} — {} answers in {}",
                record_text.to_ascii_uppercase(),
                query_name,
                records.len(),
                fmt_duration(elapsed)
            ),
        ));
        out.push(Finding::info("resolver", note_resolver.clone()));
        out.push(Finding::info(
            "transport",
            match transport {
                1 => "DNS-over-TLS on port 853, resolver certificate validated".to_string(),
                2 => "DNS-over-HTTPS on port 443, resolver certificate validated".to_string(),
                _ => "UDP with EDNS(0), 1232-byte advertised payload (unencrypted)".to_string(),
            },
        ));
        if transport == 0 {
            out.note("plain DNS is unencrypted; select DoT or DoH when resolver privacy matters");
        }

        for record in records.iter() {
            out.push(Finding::ok(
                format!("{} {}", record.kind, record.name),
                format!("{} (ttl {}s)", record.value, record.ttl),
            ));
        }
        if records.is_empty() {
            out.push(Finding::warn(
                "answers",
                "the resolver returned an empty answer section",
            ));
        }

        let rows: Vec<serde_json::Value> = records
            .iter()
            .map(|record| {
                json!({
                    "name": record.name,
                    "type": record.kind,
                    "ttl": record.ttl,
                    "value": record.value,
                })
            })
            .collect();

        Ok(out.with_data(json!({
                   "query": query_name,
                   "type": record_text.to_ascii_uppercase(),
                   "resolver": note_resolver,
        "transport": match transport {
            1 => "DoT",
            2 => "DoH",
            _ => "UDP",
        },
        "edns0": true,

                   "answers": rows,
                   "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
               })))
    }
}

pub struct PortScan;

#[async_trait]
impl Module for PortScan {
    fn meta(&self) -> &'static ModuleMeta {
        &SCAN_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let cfg = ctx.config();
        let target = params.str("target")?.to_string();
        let auth = ctx.authorize(&target)?;

        let ports = scan::parse_ports(
            params.opt("ports").unwrap_or("22,80,443,8080"),
            cfg.max_scan_ports,
        )?;
        let timeout_ms = params
            .u64_or("timeout_ms", cfg.connect_timeout_ms)
            .clamp(100, 30_000);
        let concurrency = params
            .u64_or("concurrency", cfg.max_scan_concurrency as u64)
            .clamp(1, cfg.max_scan_concurrency as u64) as usize;

        ctx.info(format!(
            "scanning {} ports on {target} with concurrency {concurrency}",
            ports.len()
        ));
        let hits = scan::scan(
            &target,
            &auth.addresses,
            &ports,
            Duration::from_millis(timeout_ms),
            concurrency,
            &ctx.cancel_token(),
            Some(ctx),
        )
        .await?;

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "target",
            format!("{target} ({} ports requested)", ports.len()),
        ));
        if hits.is_empty() {
            out.push(Finding::ok(
                "open ports",
                "none of the requested ports accepted a connection",
            ));
        } else {
            out.push(Finding::warn(
                "open ports",
                format!(
                    "{} responded: {}",
                    hits.len(),
                    hits.iter()
                        .map(|h| h.port.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        for hit in hits.iter() {
            out.push(Finding::info(
                format!("{} {}", hit.port, scan::service_name(hit.port)),
                format!(
                    "connected in {}{}",
                    fmt_duration(hit.latency),
                    hit.banner
                        .as_ref()
                        .map(|banner| format!(" — banner: {banner}"))
                        .unwrap_or_default()
                ),
            ));
        }

        let rows: Vec<serde_json::Value> = hits
            .iter()
            .map(|hit| {
                json!({
                    "port": hit.port,
                    "service": scan::service_name(hit.port),
                    "latency_ms": hit.latency.as_secs_f64() * 1000.0,
                    "banner": hit.banner,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "target": target,
            "requested": ports.len(),
            "open": rows,
        })))
    }
}
