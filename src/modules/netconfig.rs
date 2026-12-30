//! Read-only Windows network configuration snapshot.
//!
//! Adapter details come from `GetAdaptersAddresses`; routes come from
//! `GetIpForwardTable2` (IPv4 and IPv6). Nothing is changed and no traffic is
//! generated.

use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::truncate;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut AdapterAddresses,
        size: *mut u32,
    ) -> u32;
    fn GetIpForwardTable2(family: u16, table: *mut *mut c_void) -> u32;
    fn FreeMibTable(memory: *mut c_void);
}

const AF_UNSPEC: u32 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;
const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x10;
const GAA_FLAG_SKIP_ANYCAST: u32 = 0x2;
const GAA_FLAG_SKIP_MULTICAST: u32 = 0x4;
const MAX_ADAPTER_BUFFER: u32 = 8 * 1024 * 1024;
const MAX_ADAPTERS: usize = 128;
const MAX_ADDRESSES: usize = 32;
const MAX_DNS: usize = 8;
const MAX_ROUTES: usize = 2_000;

#[repr(C)]
struct SocketAddress {
    sockaddr: *const u8,
    length: i32,
    _pad: i32,
}

#[repr(C)]
struct UnicastAddress {
    length: u32,
    flags: u32,
    next: *mut UnicastAddress,
    address: SocketAddress,
    prefix_origin: u32,
    suffix_origin: u32,
    dad_state: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
    _pad: [u8; 3],
}

#[repr(C)]
struct DnsServerAddress {
    length: u32,
    reserved: u32,
    next: *mut DnsServerAddress,
    address: SocketAddress,
}

#[repr(C)]
struct AdapterAddresses {
    length: u32,
    if_index: u32,
    next: *mut AdapterAddresses,
    adapter_name: *const u8,
    first_unicast: *mut UnicastAddress,
    first_anycast: *mut c_void,
    first_multicast: *mut c_void,
    first_dns: *mut DnsServerAddress,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrInet {
    family: u16,
    bytes: [u8; 26],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IpAddressPrefix {
    prefix: SockaddrInet,
    prefix_length: u8,
    _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpforwardRow2 {
    interface_luid: u64,
    interface_index: u32,
    destination: IpAddressPrefix,
    next_hop: SockaddrInet,
    site_prefix_length: u8,
    _pad: [u8; 3],
    valid_lifetime: u32,
    preferred_lifetime: u32,
    metric: u32,
    protocol: u32,
    loopback: u8,
    autoconfigure: u8,
    publish: u8,
    immortal: u8,
    age: u32,
    origin: u32,
}

static NETCONFIG_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "include_routes",
        label: "Include routes",
        kind: ParamKind::Bool,
        default: "true",
        help: "Include the IPv4 and IPv6 route table in the snapshot.",
    },
    ParamSpec {
        key: "max",
        label: "Rows",
        kind: ParamKind::Number,
        default: "40",
        help: "Maximum adapter and route rows shown (1-200).",
    },
];

static NETCONFIG_META: ModuleMeta = ModuleMeta {
    id: "system.netconfig",
    name: "Network configuration",
    category: Category::System,
    summary:
        "Adapter addresses, DNS servers, DHCP state and IPv4/IPv6 routes in a read-only snapshot.",
    params: &NETCONFIG_PARAMS,
};

#[derive(Clone, Debug)]
struct AdapterAddress {
    family: &'static str,
    address: String,
    prefix: u8,
}

#[derive(Clone, Debug)]
struct Adapter {
    if_index: u32,
    name: String,
    description: String,
    mac: String,
    mtu: u32,
    if_type: u32,
    status: u32,
    dhcp: bool,
    ipv4: bool,
    ipv6: bool,
    dns_suffix: String,
    addresses: Vec<AdapterAddress>,
    dns: Vec<String>,
}

#[derive(Clone, Debug)]
struct Route {
    family: &'static str,
    destination: String,
    prefix_length: u8,
    next_hop: String,
    interface_index: u32,
    interface: String,
    metric: u32,
    protocol: u32,
}

fn wide(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    while length < 512 {
        let unit = unsafe { *pointer.add(length) };
        if unit == 0 {
            break;
        }
        length += 1;
    }
    let units = unsafe { std::slice::from_raw_parts(pointer, length) };
    String::from_utf16_lossy(units)
}

fn display_text(text: &str) -> String {
    let mut output = String::new();
    let mut space = false;
    for character in text.chars() {
        if character.is_control()
            || matches!(
                character,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        {
            continue;
        }
        if character.is_whitespace() {
            if !space && !output.is_empty() {
                output.push(' ');
                space = true;
            }
        } else {
            output.push(character);
            space = false;
        }
    }
    output.trim().to_string()
}

fn adapter_name(pointer: *const u8) -> String {
    if pointer.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(pointer.cast()) }
        .to_string_lossy()
        .into_owned()
}

fn socket_ip(address: &SocketAddress) -> Option<IpAddr> {
    if address.sockaddr.is_null() || address.length < 2 {
        return None;
    }
    let length = address.length as usize;
    if length > 128 {
        return None;
    }
    let family = unsafe { std::ptr::read_unaligned(address.sockaddr as *const u16) };
    match family {
        AF_INET if length >= 8 => {
            let raw = unsafe { std::ptr::read_unaligned(address.sockaddr.add(4) as *const u32) };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))))
        }
        AF_INET6 if length >= 24 => {
            let mut bytes = [0u8; 16];
            unsafe {
                std::ptr::copy_nonoverlapping(address.sockaddr.add(8), bytes.as_mut_ptr(), 16);
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn inet_ip(address: &SockaddrInet) -> Option<IpAddr> {
    match address.family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
            address.bytes[2],
            address.bytes[3],
            address.bytes[4],
            address.bytes[5],
        ))),
        AF_INET6 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&address.bytes[6..22]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn mac_string(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "none".to_string();
    }
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn status_label(status: u32) -> &'static str {
    match status {
        1 => "up",
        2 => "down",
        3 => "testing",
        4 => "unknown",
        5 => "dormant",
        6 => "not present",
        7 => "lower layer down",
        _ => "other",
    }
}

fn if_type_label(if_type: u32) -> &'static str {
    match if_type {
        6 => "ethernet",
        23 => "ppp",
        24 => "loopback",
        71 => "wifi",
        131 => "tunnel",
        237 => "wimax",
        243 => "wwan",
        _ => "other",
    }
}

fn collect_adapters() -> std::result::Result<Vec<Adapter>, String> {
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 0u32;
    let status = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size,
        )
    };
    if status == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if status != 0 && status != ERROR_BUFFER_OVERFLOW {
        return Err(format!("GetAdaptersAddresses status {status}"));
    }
    if size == 0 {
        size = 16 * 1024;
    }

    for _ in 0..3 {
        if size > MAX_ADAPTER_BUFFER {
            return Err("adapter table exceeds the 8 MiB bound".to_string());
        }
        let words = (size as usize).div_ceil(8);
        let mut buffer = vec![0u64; words];
        let mut current = size;
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                ptr::null_mut(),
                buffer.as_mut_ptr() as *mut AdapterAddresses,
                &mut current,
            )
        };
        if status == 0 {
            return Ok(parse_adapters(buffer.as_ptr() as *const AdapterAddresses));
        }
        if status != ERROR_BUFFER_OVERFLOW {
            return Err(format!("GetAdaptersAddresses status {status}"));
        }
        size = current;
    }
    Err("GetAdaptersAddresses kept growing across retries".to_string())
}

fn parse_adapters(mut current: *const AdapterAddresses) -> Vec<Adapter> {
    let mut adapters = Vec::new();
    let mut guard = 0usize;
    while !current.is_null() && guard < MAX_ADAPTERS {
        guard += 1;
        let raw = unsafe { &*current };
        let friendly = display_text(&wide(raw.friendly_name));
        let description = display_text(&wide(raw.description));
        let name = if !friendly.is_empty() {
            friendly
        } else if !description.is_empty() {
            description.clone()
        } else {
            let raw_name = display_text(&adapter_name(raw.adapter_name));
            if raw_name.is_empty() {
                format!("adapter {}", raw.if_index)
            } else {
                raw_name
            }
        };

        let mut addresses = Vec::new();
        let mut unicast = raw.first_unicast;
        let mut address_guard = 0usize;
        while !unicast.is_null() && address_guard < MAX_ADDRESSES {
            address_guard += 1;
            let entry = unsafe { &*unicast };
            if let Some(ip) = socket_ip(&entry.address) {
                let prefix = entry
                    .on_link_prefix_length
                    .min(if ip.is_ipv4() { 32 } else { 128 });
                addresses.push(AdapterAddress {
                    family: if ip.is_ipv4() { "ipv4" } else { "ipv6" },
                    address: ip.to_string(),
                    prefix,
                });
            }
            unicast = entry.next;
        }
        addresses.sort_by(|left, right| {
            left.family
                .cmp(right.family)
                .then_with(|| left.address.cmp(&right.address))
        });

        let mut dns = Vec::new();
        let mut server = raw.first_dns;
        let mut dns_guard = 0usize;
        while !server.is_null() && dns_guard < MAX_DNS {
            dns_guard += 1;
            let entry = unsafe { &*server };
            if let Some(ip) = socket_ip(&entry.address) {
                dns.push(ip.to_string());
            }
            server = entry.next;
        }

        let mac_length = (raw.physical_address_length as usize).min(raw.physical_address.len());
        adapters.push(Adapter {
            if_index: raw.if_index,
            name,
            description,
            mac: mac_string(&raw.physical_address[..mac_length]),
            mtu: raw.mtu,
            if_type: raw.if_type,
            status: raw.oper_status,
            dhcp: raw.flags & 0x4 != 0,
            ipv4: raw.flags & 0x80 != 0,
            ipv6: raw.flags & 0x100 != 0,
            dns_suffix: display_text(&wide(raw.dns_suffix)),
            addresses,
            dns,
        });
        current = raw.next;
    }
    adapters.sort_by_key(|adapter| adapter.if_index);
    adapters
}

fn collect_routes(interfaces: &HashMap<u32, String>) -> std::result::Result<Vec<Route>, String> {
    let mut table: *mut c_void = ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(0, &mut table) };
    if status == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if status != 0 {
        return Err(format!("GetIpForwardTable2 status {status}"));
    }
    if table.is_null() {
        return Ok(Vec::new());
    }

    let count = unsafe { *(table as *const u32) } as usize;
    let row_size = size_of::<MibIpforwardRow2>();
    let alignment = align_of::<MibIpforwardRow2>();
    let row_offset = (4 + alignment - 1) & !(alignment - 1);
    let base = table as *const u8;
    let mut routes = Vec::new();
    for index in 0..count.min(MAX_ROUTES) {
        let row = unsafe {
            std::ptr::read_unaligned(
                base.add(row_offset + index * row_size) as *const MibIpforwardRow2
            )
        };
        let Some(destination) = inet_ip(&row.destination.prefix) else {
            continue;
        };
        let next_hop = inet_ip(&row.next_hop)
            .filter(|ip| !ip.is_unspecified())
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "on-link".to_string());
        let prefix_length = match row.destination.prefix_length {
            0..=32 if destination.is_ipv4() => row.destination.prefix_length,
            0..=128 if destination.is_ipv6() => row.destination.prefix_length,
            _ => continue,
        };
        routes.push(Route {
            family: if destination.is_ipv4() {
                "ipv4"
            } else {
                "ipv6"
            },
            destination: format!("{destination}/{prefix_length}"),
            prefix_length,
            next_hop,
            interface_index: row.interface_index,
            interface: interfaces
                .get(&row.interface_index)
                .cloned()
                .unwrap_or_else(|| format!("if{}", row.interface_index)),
            metric: row.metric,
            protocol: row.protocol,
        });
    }
    unsafe { FreeMibTable(table) };
    routes.sort_by(|left, right| {
        left.family
            .cmp(right.family)
            .then_with(|| left.metric.cmp(&right.metric))
            .then_with(|| left.destination.cmp(&right.destination))
    });
    Ok(routes)
}

pub struct NetConfig;

#[async_trait]
impl Module for NetConfig {
    fn meta(&self) -> &'static ModuleMeta {
        &NETCONFIG_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let include_routes = params.bool_or("include_routes", true);
        let limit = params.u64_or("max", 40).clamp(1, 200) as usize;
        let adapters = collect_adapters().map_err(|message| Error::bad("iphlpapi", message))?;
        let interfaces: HashMap<u32, String> = adapters
            .iter()
            .map(|adapter| (adapter.if_index, adapter.name.clone()))
            .collect();
        let (routes, route_error) = if include_routes {
            match collect_routes(&interfaces) {
                Ok(routes) => (routes, None),
                Err(message) => (Vec::new(), Some(message)),
            }
        } else {
            (Vec::new(), None)
        };

        let up = adapters
            .iter()
            .filter(|adapter| adapter.status == 1)
            .count();
        let address_count: usize = adapters.iter().map(|adapter| adapter.addresses.len()).sum();
        let dns_count: usize = adapters.iter().map(|adapter| adapter.dns.len()).sum();
        let default_routes: Vec<&Route> = routes
            .iter()
            .filter(|route| route.prefix_length == 0)
            .collect();

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "adapters",
            format!(
                "{} adapter(s), {up} up, {address_count} address(es), {dns_count} DNS server(s)",
                adapters.len()
            ),
        ));
        if include_routes {
            out.push(Finding::info(
                "routes",
                format!(
                    "{} route(s), {} default route(s)",
                    routes.len(),
                    default_routes.len()
                ),
            ));
        } else {
            out.push(Finding::info(
                "routes",
                "not collected (include_routes=false)",
            ));
        }
        if let Some(message) = &route_error {
            out.push(Finding::warn(
                "routes",
                format!("route table unavailable: {message}"),
            ));
        }

        for adapter in adapters.iter().take(limit) {
            let addresses = if adapter.addresses.is_empty() {
                "no address".to_string()
            } else {
                adapter
                    .addresses
                    .iter()
                    .map(|entry| format!("{}/{}", entry.address, entry.prefix))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let dns = if adapter.dns.is_empty() {
                "no DNS".to_string()
            } else {
                adapter.dns.join(", ")
            };
            let family = match (adapter.ipv4, adapter.ipv6) {
                (true, true) => "dual-stack",
                (true, false) => "ipv4",
                (false, true) => "ipv6",
                (false, false) => "no IP",
            };
            let mut detail = format!(
                "{} / {} / {} / mac {} / mtu {} / {} / {}",
                status_label(adapter.status),
                if_type_label(adapter.if_type),
                family,
                adapter.mac,
                adapter.mtu,
                addresses,
                dns
            );
            if adapter.dhcp {
                detail.push_str(" / dhcp");
            }
            if !adapter.dns_suffix.is_empty() {
                detail.push_str(&format!(" / suffix {}", adapter.dns_suffix));
            }
            if !adapter.description.is_empty() && adapter.description != adapter.name {
                detail.push_str(&format!(" / {}", truncate(&adapter.description, 72)));
            }
            out.push(Finding::info(
                format!("adapter {}", adapter.if_index),
                detail,
            ));
        }

        for route in default_routes.iter().take(4) {
            out.push(Finding::info(
                format!("default {}", route.family),
                format!(
                    "via {} / {} / metric {} / proto {}",
                    route.next_hop, route.interface, route.metric, route.protocol
                ),
            ));
        }

        let non_default: Vec<&Route> = routes
            .iter()
            .filter(|route| route.prefix_length != 0)
            .take(limit)
            .collect();
        for route in non_default {
            out.push(Finding::info(
                format!("route {}", route.family),
                format!(
                    "{} via {} / {} / metric {} / proto {}",
                    route.destination,
                    route.next_hop,
                    route.interface,
                    route.metric,
                    route.protocol
                ),
            ));
        }

        if adapters.is_empty() {
            out.note("no adapters were reported by the operating system");
        }
        ctx.check()?;

        let adapter_rows: Vec<serde_json::Value> = adapters
            .iter()
            .map(|adapter| {
                json!({
                    "if_index": adapter.if_index,
                    "name": adapter.name,
                    "description": adapter.description,
                    "mac": adapter.mac,
                    "mtu": adapter.mtu,
                    "if_type": adapter.if_type,
                    "status": status_label(adapter.status),
                    "dhcp": adapter.dhcp,
                    "ipv4": adapter.ipv4,
                    "ipv6": adapter.ipv6,
                    "dns_suffix": adapter.dns_suffix,
                    "addresses": adapter.addresses.iter().map(|entry| json!({
                        "family": entry.family,
                        "address": entry.address,
                        "prefix": entry.prefix,
                    })).collect::<Vec<_>>(),
                    "dns": adapter.dns,
                })
            })
            .collect();
        let route_rows: Vec<serde_json::Value> = routes
            .iter()
            .map(|route| {
                json!({
                    "family": route.family,
                    "destination": route.destination,
                    "prefix_length": route.prefix_length,
                    "next_hop": route.next_hop,
                    "interface_index": route.interface_index,
                    "interface": route.interface,
                    "metric": route.metric,
                    "protocol": route.protocol,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "adapter_count": adapters.len(),
            "up_count": up,
            "address_count": address_count,
            "dns_count": dns_count,
            "route_count": routes.len(),
            "default_route_count": default_routes.len(),
            "route_error": route_error,
            "adapters": adapter_rows,
            "routes": route_rows,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_socket_address() {
        let bytes = [2u8, 0, 0, 0, 192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        let address = SocketAddress {
            sockaddr: bytes.as_ptr(),
            length: bytes.len() as i32,
            _pad: 0,
        };
        assert_eq!(
            socket_ip(&address),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))
        );
    }

    #[test]
    fn parses_ipv6_socket_address() {
        let mut bytes = [0u8; 28];
        bytes[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        bytes[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let address = SocketAddress {
            sockaddr: bytes.as_ptr(),
            length: bytes.len() as i32,
            _pad: 0,
        };
        assert_eq!(socket_ip(&address), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn parses_route_inet_layouts() {
        let mut v4 = [0u8; 26];
        v4[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
        v4[2..6].copy_from_slice(&[10, 20, 30, 40]);
        assert_eq!(
            inet_ip(&SockaddrInet {
                family: AF_INET,
                bytes: v4
            }),
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)))
        );

        let mut v6 = [0u8; 26];
        v6[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        v6[6..22].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            inet_ip(&SockaddrInet {
                family: AF_INET6,
                bytes: v6
            }),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
    }

    #[test]
    fn strips_control_and_bidi_marks() {
        assert_eq!(display_text("\u{200f}Ethernet\u{200b} 3"), "Ethernet 3");
        assert_eq!(display_text("  Wi-Fi   adapter  "), "Wi-Fi adapter");
        assert_eq!(display_text(""), "");
    }

    #[test]
    fn formats_mac_addresses() {
        assert_eq!(
            mac_string(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]),
            "00:1a:2b:3c:4d:5e"
        );
        assert_eq!(mac_string(&[]), "none");
    }

    #[test]
    fn labels_known_adapter_states() {
        assert_eq!(status_label(1), "up");
        assert_eq!(status_label(2), "down");
        assert_eq!(if_type_label(71), "wifi");
        assert_eq!(if_type_label(9999), "other");
    }

    #[test]
    fn route_rows_have_a_stable_windows_layout() {
        assert_eq!(size_of::<SockaddrInet>(), 28);
        assert_eq!(size_of::<IpAddressPrefix>(), 32);
        assert_eq!(size_of::<MibIpforwardRow2>(), 104);
    }
}
