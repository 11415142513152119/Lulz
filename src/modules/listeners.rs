//! Local listening-socket inventory through `iphlpapi`.
//!
//! The module reads the kernel's owned-PID TCP and UDP tables. It never dials a
//! remote host, changes a socket or asks for elevation; process names come from
//! `sysinfo` and may be unavailable for protected processes.

use std::collections::{BTreeSet, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};

use async_trait::async_trait;
use serde_json::json;
use sysinfo::{Pid, ProcessesToUpdate, System};

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::truncate;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        address_family: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        address_family: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
const UDP_TABLE_OWNER_PID: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_DATA: u32 = 232;
const MAX_TABLE_BYTES: u32 = 16 * 1024 * 1024;
const MAX_ROWS: usize = 4_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    _state: u32,
    local_addr: u32,
    local_port: u32,
    _remote_addr: u32,
    _remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcp6RowOwnerPid {
    local_addr: [u8; 16],
    _local_scope_id: u32,
    local_port: u32,
    _remote_addr: [u8; 16],
    _remote_scope_id: u32,
    _remote_port: u32,
    _state: u32,
    owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdpRowOwnerPid {
    local_addr: u32,
    local_port: u32,
    owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdp6RowOwnerPid {
    local_addr: [u8; 16],
    _local_scope_id: u32,
    local_port: u32,
    owning_pid: u32,
}

type TableFn = unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, u32, u32) -> u32;

static LISTENER_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "include_udp",
        label: "Include UDP",
        kind: ParamKind::Bool,
        default: "true",
        help: "Include bound UDP endpoints, which are not necessarily listening services.",
    },
    ParamSpec {
        key: "max",
        label: "Rows",
        kind: ParamKind::Number,
        default: "30",
        help: "Maximum socket rows shown (1-200); structured data is capped at 4,000.",
    },
];

static LISTENER_META: ModuleMeta = ModuleMeta {
    id: "network.listeners",
    name: "Listening sockets",
    category: Category::Network,
    summary: "Native TCP listeners and UDP endpoints with local address, port and owning process.",
    params: &LISTENER_PARAMS,
};

fn query_table(call: TableFn, family: u32, class: u32) -> std::result::Result<Vec<u8>, String> {
    let mut size = 0u32;
    let mut attempts = 0;
    loop {
        let status = unsafe { call(std::ptr::null_mut(), &mut size, 0, family, class, 0) };
        if status == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if status == 0 {
            return Ok(Vec::new());
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("iphlpapi status {status}"));
        }
        if size == 0 || size > MAX_TABLE_BYTES {
            return Err("socket table size is outside the supported bound".to_string());
        }
        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            call(
                buffer.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                family,
                class,
                0,
            )
        };
        if status == 0 {
            return Ok(buffer);
        }
        if status != ERROR_INSUFFICIENT_BUFFER || attempts >= 2 {
            return Err(format!("iphlpapi status {status}"));
        }
        attempts += 1;
    }
}

fn parse_rows<T: Copy>(buffer: &[u8]) -> Vec<T> {
    let Some(count) = buffer
        .get(..4)
        .map(|head| u32::from_ne_bytes([head[0], head[1], head[2], head[3]]) as usize)
    else {
        return Vec::new();
    };
    let row_size = size_of::<T>();
    if row_size == 0 {
        return Vec::new();
    }
    (0..count)
        .take(MAX_ROWS)
        .filter_map(|index| {
            let start = 4 + index * row_size;
            let bytes = buffer.get(start..start + row_size)?;
            Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const T) })
        })
        .collect()
}

fn port_from_raw(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn ipv4_from_raw(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(raw))
}

fn ipv6_from_raw(raw: &[u8; 16]) -> Ipv6Addr {
    Ipv6Addr::from(*raw)
}

fn wildcard(address: &str) -> bool {
    address == "0.0.0.0" || address == "::"
}

#[derive(Clone, Debug)]
struct Listener {
    protocol: &'static str,
    family: &'static str,
    address: String,
    display_address: String,
    port: u16,
    pid: u32,
    process: String,
}

impl Listener {
    fn new(
        protocol: &'static str,
        family: &'static str,
        address: String,
        port: u16,
        pid: u32,
        process: String,
    ) -> Self {
        let display_address = if family == "ipv6" {
            format!("[{address}]")
        } else {
            address.clone()
        };
        Self {
            protocol,
            family,
            address,
            display_address,
            port,
            pid,
            process,
        }
    }
}

fn collect(include_udp: bool) -> std::result::Result<Vec<Listener>, String> {
    let mut sockets: Vec<(&'static str, &'static str, String, u16, u32)> = Vec::new();

    for (family, address_family) in [("ipv4", AF_INET), ("ipv6", AF_INET6)] {
        let buffer = query_table(
            GetExtendedTcpTable,
            address_family,
            TCP_TABLE_OWNER_PID_LISTENER,
        )?;
        if family == "ipv4" {
            for row in parse_rows::<MibTcpRowOwnerPid>(&buffer) {
                sockets.push((
                    "tcp",
                    family,
                    ipv4_from_raw(row.local_addr).to_string(),
                    port_from_raw(row.local_port),
                    row.owning_pid,
                ));
            }
        } else {
            for row in parse_rows::<MibTcp6RowOwnerPid>(&buffer) {
                let address = ipv6_from_raw(&row.local_addr).to_string();
                sockets.push((
                    "tcp",
                    family,
                    address,
                    port_from_raw(row.local_port),
                    row.owning_pid,
                ));
            }
        }

        if include_udp {
            let buffer = query_table(GetExtendedUdpTable, address_family, UDP_TABLE_OWNER_PID)?;
            if family == "ipv4" {
                for row in parse_rows::<MibUdpRowOwnerPid>(&buffer) {
                    sockets.push((
                        "udp",
                        family,
                        ipv4_from_raw(row.local_addr).to_string(),
                        port_from_raw(row.local_port),
                        row.owning_pid,
                    ));
                }
            } else {
                for row in parse_rows::<MibUdp6RowOwnerPid>(&buffer) {
                    let address = ipv6_from_raw(&row.local_addr).to_string();
                    sockets.push((
                        "udp",
                        family,
                        address,
                        port_from_raw(row.local_port),
                        row.owning_pid,
                    ));
                }
            }
        }
    }

    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::All, true);
    let mut listeners: Vec<Listener> = sockets
        .into_iter()
        .take(MAX_ROWS)
        .map(|(protocol, family, address, port, pid)| {
            let process = system
                .process(Pid::from_u32(pid))
                .map(|process| process.name().to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_string());
            Listener::new(protocol, family, address, port, pid, process)
        })
        .collect();
    listeners.sort_by(|left, right| {
        left.port
            .cmp(&right.port)
            .then_with(|| left.protocol.cmp(right.protocol))
            .then_with(|| left.family.cmp(right.family))
    });
    Ok(listeners)
}

pub struct Listeners;

#[async_trait]
impl Module for Listeners {
    fn meta(&self) -> &'static ModuleMeta {
        &LISTENER_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let include_udp = params.bool_or("include_udp", true);
        let limit = params.u64_or("max", 30).clamp(1, 200) as usize;
        let listeners = collect(include_udp).map_err(|message| Error::bad("iphlpapi", message))?;

        let tcp = listeners
            .iter()
            .filter(|listener| listener.protocol == "tcp")
            .count();
        let udp = listeners.len().saturating_sub(tcp);
        let exposed = listeners
            .iter()
            .filter(|listener| wildcard(&listener.address))
            .count();
        let pids: HashSet<u32> = listeners.iter().map(|listener| listener.pid).collect();
        let processes: BTreeSet<&str> = listeners
            .iter()
            .map(|listener| listener.process.as_str())
            .collect();

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "listeners",
            format!(
                "{tcp} TCP listener(s) · {udp} UDP endpoint(s) · {} process(es)",
                pids.len()
            ),
        ));
        out.push(Finding::info(
            "exposure",
            format!(
                "{exposed} socket(s) bind all interfaces; the local firewall still decides reachability"
            ),
        ));
        if listeners.is_empty() {
            out.push(Finding::ok(
                "listeners",
                "no TCP listeners or UDP endpoints",
            ));
        } else {
            out.push(Finding::info(
                "processes",
                processes.into_iter().take(8).collect::<Vec<_>>().join(", "),
            ));
        }

        for listener in listeners.iter().take(limit) {
            out.push(Finding::info(
                format!(
                    "{} {}:{}",
                    listener.protocol, listener.display_address, listener.port
                ),
                format!(
                    "{} · pid {} · {}",
                    listener.family,
                    listener.pid,
                    truncate(&listener.process, 48)
                ),
            ));
        }

        ctx.check()?;
        let rows: Vec<serde_json::Value> = listeners
            .iter()
            .map(|listener| {
                json!({
                    "protocol": listener.protocol,
                    "family": listener.family,
                    "address": listener.address,
                    "port": listener.port,
                    "pid": listener.pid,
                    "process": listener.process,
                    "wildcard": wildcard(&listener.address),
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "listener_count": listeners.len(),
            "tcp_count": tcp,
            "udp_count": udp,
            "wildcard": exposed,
            "process_count": pids.len(),
            "listeners": rows,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_order_ports_are_decoded() {
        assert_eq!(port_from_raw(0x5000), 80);
        assert_eq!(port_from_raw(0x901F), 8080);
        assert_eq!(port_from_raw(0), 0);
    }

    #[test]
    fn network_order_addresses_are_decoded() {
        assert_eq!(ipv4_from_raw(0x0100_007F), Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(ipv4_from_raw(0), Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn wildcard_addresses_are_recognised() {
        assert!(wildcard("0.0.0.0"));
        assert!(wildcard("::"));
        assert!(!wildcard("127.0.0.1"));
        assert!(!wildcard("[::]"));
    }

    #[test]
    fn table_rows_respect_the_declared_count_and_bounds() {
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Row {
            port: u32,
            pid: u32,
        }
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&2u32.to_ne_bytes());
        buffer.extend_from_slice(&0x5000u32.to_ne_bytes());
        buffer.extend_from_slice(&4u32.to_ne_bytes());
        buffer.extend_from_slice(&0x901Fu32.to_ne_bytes());
        buffer.extend_from_slice(&44u32.to_ne_bytes());
        let rows = parse_rows::<Row>(&buffer);
        assert_eq!(rows.len(), 2);
        assert_eq!(port_from_raw(rows[0].port), 80);
        assert_eq!(rows[1].pid, 44);

        buffer.truncate(buffer.len() - 4);
        assert_eq!(parse_rows::<Row>(&buffer).len(), 1);
    }
}
