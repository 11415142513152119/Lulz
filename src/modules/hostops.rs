//! Scope-checked multi-host reachability.
//!
//! Both modules use TCP connect only. There is no SYN scan, no UDP scan, no
//! ICMP flood and no payload; a host is "alive" when a bounded set of ports
//! accepts a connection. Every address is authorized individually before a
//! socket is created.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::task::JoinSet;

use crate::core::scope::Rule;
use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};

static HOSTS_PARAMS: [ParamSpec; 4] = [
    ParamSpec {
        key: "cidr",
        label: "Authorized CIDR",
        kind: ParamKind::Text,
        default: "192.168.56.0/24",
        help: "IPv4 network to sweep, /24 or narrower. The network must already be in scope.",
    },
    ParamSpec {
        key: "ports",
        label: "Probe ports",
        kind: ParamKind::Text,
        default: "80,443,445,22",
        help: "Comma-separated TCP ports (maximum 8).",
    },
    ParamSpec {
        key: "max_hosts",
        label: "Host budget",
        kind: ParamKind::Number,
        default: "256",
        help: "Maximum addresses walked from the CIDR (1-256).",
    },
    ParamSpec {
        key: "timeout_ms",
        label: "Timeout ms",
        kind: ParamKind::Number,
        default: "500",
        help: "Per-port connect timeout (100-3000).",
    },
];

static HOSTS_META: ModuleMeta = ModuleMeta {
    id: "recon.hosts",
    name: "Host discovery",
    category: Category::Network,
    summary: "Walks a bounded IPv4 CIDR and reports addresses that accept a TCP connection on a small set of ports. Scope is checked per address.",
    params: &HOSTS_PARAMS,
};

pub struct HostDiscovery;

static SWEEP_PARAMS: [ParamSpec; 4] = [
    ParamSpec {
        key: "targets",
        label: "Targets",
        kind: ParamKind::Multiline,
        default: "127.0.0.1",
        help: "One host or IP per line; every line is scope-checked. Maximum 64 lines.",
    },
    ParamSpec {
        key: "ports",
        label: "Probe ports",
        kind: ParamKind::Text,
        default: "80,443,445,22",
        help: "Comma-separated TCP ports (maximum 8).",
    },
    ParamSpec {
        key: "max",
        label: "Rows",
        kind: ParamKind::Number,
        default: "20",
        help: "Maximum target rows retained in data (1-64).",
    },
    ParamSpec {
        key: "timeout_ms",
        label: "Timeout ms",
        kind: ParamKind::Number,
        default: "700",
        help: "Per-port connect timeout (100-3000).",
    },
];

static SWEEP_META: ModuleMeta = ModuleMeta {
    id: "recon.sweep",
    name: "Multi-target sweep",
    category: Category::Network,
    summary: "Checks a bounded, explicitly listed set of authorized hosts for open ports with TCP connect. Each target is authorized separately.",
    params: &SWEEP_PARAMS,
};

pub struct MultiTargetSweep;

fn parse_ports(value: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let port: u16 = part
            .parse()
            .map_err(|_| Error::other(format!("'{part}' is not a TCP port")))?;
        if port == 0 {
            return Err(Error::other("port 0 is not connectable".to_string()));
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(Error::other(
            "at least one TCP port is required".to_string(),
        ));
    }
    if ports.len() > 8 {
        return Err(Error::other(
            "at most 8 probe ports are allowed".to_string(),
        ));
    }
    Ok(ports)
}

fn cidr_bounds(value: &str) -> Result<(Ipv4Addr, u8, u32)> {
    let Some(Rule::Cidr {
        network: IpAddr::V4(network),
        prefix,
    }) = Rule::parse(value)
    else {
        return Err(Error::other(
            "cidr must be a single IPv4 network such as 192.168.56.0/24".to_string(),
        ));
    };
    if prefix < 24 {
        return Err(Error::other(
            "refusing a network broader than /24; enumerate a narrower lab CIDR".to_string(),
        ));
    }
    let size = 1u32 << (32 - prefix as u32);
    let mask = u32::MAX << (32 - prefix as u32);
    Ok((Ipv4Addr::from(u32::from(network) & mask), prefix, size))
}

fn host_at(base: Ipv4Addr, index: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(base).wrapping_add(index))
}

async fn open_ports(address: SocketAddr, ports: &[u16], timeout: Duration) -> Vec<u16> {
    let mut open = Vec::new();
    for &port in ports {
        let socket = SocketAddr::new(address.ip(), port);
        if tokio::time::timeout(timeout, tokio::net::TcpStream::connect(socket))
            .await
            .map(|result| result.is_ok())
            .unwrap_or(false)
        {
            open.push(port);
        }
    }
    open
}

async fn bounded_sweep(
    targets: Vec<(String, SocketAddr)>,
    ports: Vec<u16>,
    timeout: Duration,
    concurrency: usize,
    ctx: &ModuleContext,
) -> Result<Vec<(String, SocketAddr, Vec<u16>)>> {
    let mut tasks = JoinSet::new();
    let mut results = Vec::new();
    let mut iterator = targets.into_iter();
    let mut in_flight = 0usize;
    loop {
        while in_flight < concurrency {
            let Some((label, address)) = iterator.next() else {
                break;
            };
            let ports = ports.clone();
            tasks.spawn(async move {
                let open = open_ports(address, &ports, timeout).await;
                (label, address, open)
            });
            in_flight += 1;
        }
        if in_flight == 0 {
            break;
        }
        ctx.check()?;
        let Some(joined) = tasks.join_next().await else {
            break;
        };
        in_flight = in_flight.saturating_sub(1);
        match joined {
            Ok(result) => results.push(result),
            Err(err) => {
                if err.is_panic() {
                    return Err(Error::other("a sweep worker panicked"));
                }
            }
        }
    }
    if ctx.check().is_err() {
        tasks.abort_all();
        return Err(Error::Cancelled);
    }
    results.sort_by_key(|(_, address, _)| *address);
    Ok(results)
}

#[async_trait]
impl Module for HostDiscovery {
    fn meta(&self) -> &'static ModuleMeta {
        &HOSTS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let cidr = params.str("cidr")?.to_string();
        let ports = parse_ports(params.str("ports")?)?;
        let max_hosts = params.u64_or("max_hosts", 256).clamp(1, 256) as u32;
        let timeout = Duration::from_millis(params.u64_or("timeout_ms", 500).clamp(100, 3000));
        let (network, prefix, available) = cidr_bounds(&cidr)?;
        let total = available.min(max_hosts);
        let skip_edges = prefix <= 30 && total > 2;
        let first = if skip_edges { 1 } else { 0 };
        let last = if skip_edges { total - 1 } else { total };
        let mut targets = Vec::new();
        for index in first..last {
            let address = host_at(network, index);
            let ip = IpAddr::V4(address);
            ctx.authorize(&ip.to_string())?;
            targets.push((ip.to_string(), SocketAddr::new(ip, 0)));
        }
        ctx.check()?;
        if targets.is_empty() {
            let mut out = ModuleOutput::new();
            out.push(Finding::info(
                "cidr",
                format!("{cidr} has no usable host addresses in this budget"),
            ));
            return Ok(out.with_data(json!({ "alive": 0, "total": 0, "hosts": [] })));
        }
        let results = bounded_sweep(targets, ports.clone(), timeout, 24, ctx).await?;
        let alive: Vec<_> = results
            .iter()
            .filter(|(_, _, open)| !open.is_empty())
            .collect();
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "cidr",
            format!(
                "{cidr} · {total} address(es) in budget · {} alive",
                alive.len()
            ),
        ));
        for (label, _, open) in alive.iter().take(64) {
            out.push(Finding::ok(
                format!("host {label}"),
                format!(
                    "open tcp/{}",
                    open.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", tcp/")
                ),
            ));
        }
        if alive.is_empty() {
            out.push(Finding::info(
                "hosts",
                "no host accepted any probe port; firewalled hosts are not declared dead",
            ));
        }
        out.note("TCP connect only; no ping, SYN, UDP, OS fingerprint or service exploit. Firewalled hosts can be missed.");
        let hosts: Vec<serde_json::Value> = results
            .iter()
            .map(|(label, address, open)| {
                json!({
                    "host": label,
                    "address": address.ip().to_string(),
                    "open_ports": open,
                })
            })
            .collect();
        Ok(out.with_data(json!({
            "alive": alive.len(),
            "total": total,
            "ports": ports,
            "hosts": hosts,
        })))
    }
}

#[async_trait]
impl Module for MultiTargetSweep {
    fn meta(&self) -> &'static ModuleMeta {
        &SWEEP_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let targets = params.str("targets")?.to_string();
        let ports = parse_ports(params.str("ports")?)?;
        let timeout = Duration::from_millis(params.u64_or("timeout_ms", 700).clamp(100, 3000));
        let limit = params.u64_or("max", 20).clamp(1, 64) as usize;
        let mut planned = Vec::new();
        let mut seen = BTreeMap::new();
        for line in targets.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if planned.len() >= 64 {
                return Err(Error::other(
                    "at most 64 sweep targets are allowed".to_string(),
                ));
            }
            if line.split_whitespace().count() != 1 {
                return Err(Error::other(format!(
                    "target '{line}' must be a single host or address"
                )));
            }
            let authorization = ctx.authorize(line)?;
            let Some(address) = authorization.addresses.into_iter().next() else {
                continue;
            };
            if seen.insert(address, line.to_string()).is_none() {
                planned.push((line.to_string(), SocketAddr::new(address, 0)));
            }
        }
        if planned.is_empty() {
            let mut out = ModuleOutput::new();
            out.push(Finding::info(
                "targets",
                "no authorized target resolved to an address",
            ));
            return Ok(out.with_data(json!({ "alive": 0, "targets": [] })));
        }
        ctx.check()?;
        let results = bounded_sweep(planned, ports.clone(), timeout, 8, ctx).await?;
        let alive = results
            .iter()
            .filter(|(_, _, open)| !open.is_empty())
            .count();
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "targets",
            format!("{} authorized target(s) · {alive} responded", results.len()),
        ));
        for (label, address, open) in results.iter().take(limit) {
            if open.is_empty() {
                out.push(Finding::info(
                    format!("target {label}"),
                    format!("{}: no probe port accepted a connection", address.ip()),
                ));
            } else {
                out.push(Finding::ok(
                    format!("target {label}"),
                    format!(
                        "{}: open tcp/{}",
                        address.ip(),
                        open.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", tcp/")
                    ),
                ));
            }
        }
        out.note(
            "TCP connect reachability only; no authentication, banner parsing or payload is sent.",
        );
        let rows: Vec<serde_json::Value> = results
            .iter()
            .map(|(label, address, open)| {
                json!({
                    "target": label,
                    "address": address.ip().to_string(),
                    "open_ports": open,
                    "alive": !open.is_empty(),
                })
            })
            .collect();
        Ok(out.with_data(json!({
            "alive": alive,
            "targets": rows,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_probe_ports() {
        assert_eq!(parse_ports("80,443, 22").unwrap(), vec![80, 443, 22]);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("1,2,3,4,5,6,7,8,9").is_err());
    }

    #[test]
    fn refuses_broad_and_non_cidr_input() {
        assert!(cidr_bounds("10.0.0.0/16").is_err());
        assert!(cidr_bounds("10.0.0.1").is_err());
        assert!(cidr_bounds("not-a-network").is_err());
        assert_eq!(cidr_bounds("192.168.56.0/24").unwrap().2, 256);
        assert_eq!(cidr_bounds("192.168.56.1/32").unwrap().2, 1);
    }

    #[test]
    fn host_offsets_are_exact() {
        let base = Ipv4Addr::new(192, 168, 56, 0);
        assert_eq!(host_at(base, 1), Ipv4Addr::new(192, 168, 56, 1));
        assert_eq!(host_at(base, 255), Ipv4Addr::new(192, 168, 56, 255));
    }
}
