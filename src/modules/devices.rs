//! USB storage history from the Windows device enumeration.
//!
//! `USBSTOR` records each mass-storage device the host has enumerated, including
//! devices that are no longer attached. This module reads those keys only; it does
//! not open the device, mount a volume or alter the registry.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde_json::json;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::truncate;

const USBSTOR: &str = "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR";
const MAX_DEVICES: usize = 500;

static USB_PARAMS: [ParamSpec; 1] = [ParamSpec {
    key: "max",
    label: "Rows",
    kind: ParamKind::Number,
    default: "20",
    help: "Maximum device rows shown (1-100); structured data keeps up to 500.",
}];

static USB_META: ModuleMeta = ModuleMeta {
    id: "system.usb_history",
    name: "USB storage history",
    category: Category::System,
    summary: "Reads USBSTOR to list mass-storage devices the host has enumerated, including detached devices.",
    params: &USB_PARAMS,
};

fn decode_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    if units.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&units))
    }
}

fn read_string(key: &RegKey, name: &str) -> Option<String> {
    let raw = key.get_raw_value(name).ok()?;
    decode_string(&raw.bytes).filter(|value| !value.trim().is_empty())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeviceKey {
    bus: String,
    vendor: Option<String>,
    product: Option<String>,
    revision: Option<String>,
}

fn parse_device_key(key: &str) -> DeviceKey {
    let mut parts = key.split('&');
    let bus = parts.next().unwrap_or_default().to_string();
    let mut vendor = None;
    let mut product = None;
    let mut revision = None;
    for part in parts {
        let lower = part.to_ascii_lowercase();
        if lower.starts_with("ven_") {
            vendor = part.get(4..).map(clean_token);
        } else if lower.starts_with("prod_") {
            product = part.get(5..).map(clean_token);
        } else if lower.starts_with("rev_") {
            revision = part.get(4..).map(clean_token);
        }
    }
    DeviceKey {
        bus: if bus.is_empty() {
            "unknown".to_string()
        } else {
            bus
        },
        vendor: vendor.filter(|value| !value.is_empty()),
        product: product.filter(|value| !value.is_empty()),
        revision: revision.filter(|value| !value.is_empty()),
    }
}

fn clean_token(value: &str) -> String {
    value.replace('_', " ").trim().to_string()
}

fn instance_serial(instance: &str) -> String {
    // USBSTOR instances normally end in `&0`. The last remaining segment is the
    // device serial; leading segments encode the port/hub path.
    let without_port = instance.trim_end_matches("&0");
    without_port
        .rsplit('&')
        .next()
        .unwrap_or(without_port)
        .trim()
        .to_string()
}

#[derive(Clone, Debug)]
struct UsbDevice {
    class: String,
    bus: String,
    vendor: Option<String>,
    product: Option<String>,
    revision: Option<String>,
    instance: String,
    serial: String,
    friendly: String,
    description: Option<String>,
    manufacturer: Option<String>,
    service: Option<String>,
    container: Option<String>,
}

fn collect_devices() -> std::result::Result<Vec<UsbDevice>, String> {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Some(key) = root.open_subkey_with_flags(USBSTOR, KEY_READ).ok() else {
        return Ok(Vec::new());
    };
    let mut devices = Vec::new();
    for class in key.enum_keys().flatten() {
        if class.eq_ignore_ascii_case("Properties") {
            continue;
        }
        let Ok(class_key) = key.open_subkey_with_flags(&class, KEY_READ) else {
            continue;
        };
        for instance in class_key.enum_keys().flatten() {
            if devices.len() >= MAX_DEVICES {
                break;
            }
            let Ok(instance_key) = class_key.open_subkey_with_flags(&instance, KEY_READ) else {
                continue;
            };
            let parsed = parse_device_key(&class);
            let description = read_string(&instance_key, "DeviceDesc");
            let manufacturer = read_string(&instance_key, "Mfg");
            let friendly = read_string(&instance_key, "FriendlyName")
                .or_else(|| {
                    description
                        .as_deref()
                        .filter(|value| !value.starts_with('@'))
                        .map(str::to_string)
                })
                .or_else(|| match (&parsed.vendor, &parsed.product) {
                    (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
                    (Some(vendor), None) => Some(vendor.clone()),
                    (None, Some(product)) => Some(product.clone()),
                    (None, None) => None,
                })
                .unwrap_or_else(|| format!("{} device", parsed.bus));
            let serial = instance_serial(&instance);
            devices.push(UsbDevice {
                class: class.clone(),
                bus: parsed.bus,
                vendor: parsed.vendor,
                product: parsed.product,
                revision: parsed.revision,
                instance: instance.clone(),
                serial,
                friendly,
                description,
                manufacturer,
                service: read_string(&instance_key, "Service"),
                container: read_string(&instance_key, "ContainerID"),
            });
        }
    }
    devices.sort_by_key(|device| device.friendly.to_ascii_lowercase());
    Ok(devices)
}

pub struct UsbHistory;

#[async_trait]
impl Module for UsbHistory {
    fn meta(&self) -> &'static ModuleMeta {
        &USB_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let limit = params.u64_or("max", 20).clamp(1, 100) as usize;
        let devices = collect_devices().map_err(|message| Error::bad("USBSTOR", message))?;
        let vendors: BTreeSet<&str> = devices
            .iter()
            .filter_map(|device| device.vendor.as_deref())
            .collect();
        let classes: BTreeSet<&str> = devices.iter().map(|device| device.class.as_str()).collect();

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "usb storage",
            format!(
                "{} historic record(s) · {} vendor(s) · {} device class(es)",
                devices.len(),
                vendors.len(),
                classes.len()
            ),
        ));
        if devices.is_empty() {
            out.push(Finding::ok(
                "usb storage",
                "USBSTOR has no mass-storage records on this host",
            ));
        } else {
            out.push(Finding::info(
                "interpretation",
                "USBSTOR is historical: a listed device is not necessarily attached now",
            ));
        }
        for device in devices.iter().take(limit) {
            let detail = [
                device.vendor.as_deref(),
                device.product.as_deref(),
                device.revision.as_deref(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
            out.push(Finding::info(
                format!("USB {}", truncate(&device.friendly, 32)),
                if detail.is_empty() {
                    format!("{} · serial {}", device.bus, truncate(&device.serial, 40))
                } else {
                    format!(
                        "{detail} · {} · serial {}",
                        device.bus,
                        truncate(&device.serial, 40)
                    )
                },
            ));
        }

        ctx.check()?;
        let rows: Vec<serde_json::Value> = devices
            .iter()
            .map(|device| {
                json!({
                    "friendly": device.friendly,
                    "class": device.class,
                    "bus": device.bus,
                    "vendor": device.vendor,
                    "product": device.product,
                    "revision": device.revision,
                    "instance": device.instance,
                    "serial": device.serial,
                    "description": device.description,
                    "manufacturer": device.manufacturer,
                    "service": device.service,
                    "container_id": device.container,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "device_count": devices.len(),
            "vendor_count": vendors.len(),
            "class_count": classes.len(),
            "devices": rows,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_usbstor_class_keys() {
        let parsed = parse_device_key("Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00");
        assert_eq!(parsed.bus, "Disk");
        assert_eq!(parsed.vendor.as_deref(), Some("SanDisk"));
        assert_eq!(parsed.product.as_deref(), Some("Cruzer Blade"));
        assert_eq!(parsed.revision.as_deref(), Some("1.00"));
    }

    #[test]
    fn tolerates_keys_without_vendor_or_product() {
        let parsed = parse_device_key("Disk");
        assert_eq!(parsed.bus, "Disk");
        assert!(parsed.vendor.is_none());
        assert!(parsed.product.is_none());
        assert_eq!(instance_serial("ABC123&0"), "ABC123");
        assert_eq!(
            instance_serial("8&1119ba64&0&E6647C74034F1A31&0"),
            "E6647C74034F1A31"
        );
    }

    #[test]
    fn tokens_are_display_safe() {
        assert_eq!(clean_token("Flash_Drive_2"), "Flash Drive 2");
        assert_eq!(instance_serial("NO-SERIAL"), "NO-SERIAL");
    }
}
