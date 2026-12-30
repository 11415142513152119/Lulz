//! System modules: host inventory, process monitoring and a configuration audit.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System};

use crate::core::paths::AppPaths;
use crate::core::{Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::{fmt_bytes, fmt_duration, fmt_duration_secs};

static INFO_META: ModuleMeta = ModuleMeta {
    id: "system.info",
    name: "Host inventory",
    category: Category::System,
    summary: "Operating system, CPU, memory, disks, network interfaces and uptime.",
    params: &[],
};

static PROCESS_PARAMS: [ParamSpec; 3] = [
    ParamSpec {
        key: "top",
        label: "Rows",
        kind: ParamKind::Number,
        default: "12",
        help: "How many processes to list (1-64).",
    },
    ParamSpec {
        key: "sort",
        label: "Sort by",
        kind: ParamKind::Choice(&["cpu", "memory"]),
        default: "cpu",
        help: "Sorting metric for the process list.",
    },
    ParamSpec {
        key: "filter",
        label: "Name filter",
        kind: ParamKind::Text,
        default: "",
        help: "Case-insensitive match on process name or executable path.",
    },
];

static PROCESS_META: ModuleMeta = ModuleMeta {
    id: "system.processes",
    name: "Process monitor",
    category: Category::System,
    summary: "Lists running processes by CPU or memory, with executable paths.",
    params: &PROCESS_PARAMS,
};

static AUDIT_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "probe_loopback",
        label: "Probe loopback",
        kind: ParamKind::Bool,
        default: "true",
        help: "Check which of the listed ports are listening on 127.0.0.1.",
    },
    ParamSpec {
        key: "ports",
        label: "Loopback ports",
        kind: ParamKind::Text,
        default: "22,80,135,139,445,3389,5900,6379,8080,8443",
        help: "Ports inspected on loopback only; never leaves this machine.",
    },
];

static AUDIT_META: ModuleMeta = ModuleMeta {
    id: "system.audit",
    name: "Configuration audit",
    category: Category::System,
    summary: "Checks temp-directory binaries, secret-like env names, PATH hygiene, config permissions and local listeners.",
    params: &AUDIT_PARAMS,
};

pub struct SystemInfo;

#[async_trait]
impl Module for SystemInfo {
    fn meta(&self) -> &'static ModuleMeta {
        &INFO_META
    }

    async fn run(&self, ctx: &ModuleContext, _params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let mut system = System::new_all();
        system.refresh_all();

        let mut out = ModuleOutput::new();
        let host = System::host_name().unwrap_or_else(|| "unknown".to_string());
        let os = format!(
            "{} {}",
            System::name().unwrap_or_else(|| "unknown".to_string()),
            System::os_version().unwrap_or_default()
        )
        .trim()
        .to_string();
        let kernel = System::kernel_version().unwrap_or_else(|| "unknown".to_string());

        out.push(Finding::info("host", host.clone()));
        out.push(Finding::info("operating system", os.clone()));
        out.push(Finding::info("kernel", kernel.clone()));
        out.push(Finding::info(
            "architecture",
            format!("{}-bit", usize::BITS),
        ));

        let cpus = system.cpus();
        let cores = cpus.len();
        let brand = cpus
            .first()
            .map(|cpu| cpu.brand().trim().to_string())
            .unwrap_or_default();
        let frequency = cpus.first().map(|cpu| cpu.frequency()).unwrap_or(0);
        out.push(Finding::info(
            "cpu",
            format!("{cores} logical cores @ {frequency} MHz {brand}"),
        ));
        out.push(Finding::info(
            "memory",
            format!(
                "{} in use of {} ({} available)",
                fmt_bytes(system.used_memory()),
                fmt_bytes(system.total_memory()),
                fmt_bytes(system.available_memory())
            ),
        ));
        out.push(Finding::info(
            "swap",
            format!(
                "{} in use of {}",
                fmt_bytes(system.used_swap()),
                fmt_bytes(system.total_swap())
            ),
        ));
        out.push(Finding::info("uptime", fmt_duration_secs(System::uptime())));
        out.push(Finding::info(
            "processes",
            system.processes().len().to_string(),
        ));

        ctx.check()?;
        let mut disks = Disks::new_with_refreshed_list();
        disks.refresh(true);
        let mut disk_rows = Vec::new();
        for disk in disks.iter() {
            let total = disk.total_space();
            let free = disk.available_space();
            let used = total.saturating_sub(free);
            let label = format!(
                "{} ({})",
                disk.mount_point().display(),
                disk.name().to_string_lossy()
            );
            out.push(Finding::info(
                "disk",
                format!("{label} — {} free of {}", fmt_bytes(free), fmt_bytes(total)),
            ));
            disk_rows.push(json!({
                "mount": disk.mount_point().display().to_string(),
                "file_system": disk.file_system().to_string_lossy(),
                "total": total,
                "used": used,
                "free": free,
            }));
        }

        let mut networks = Networks::new_with_refreshed_list();
        networks.refresh(true);
        let mut interface_rows = Vec::new();
        for (name, data) in networks.iter() {
            let ips: Vec<String> = data
                .ip_networks()
                .iter()
                .map(|network| format!("{}/{}", network.addr, network.prefix))
                .collect();
            out.push(Finding::info(
                format!("interface {name}"),
                format!(
                    "{} / {} / rx {} / tx {}",
                    if ips.is_empty() {
                        "no address".to_string()
                    } else {
                        ips.join(", ")
                    },
                    data.mac_address(),
                    fmt_bytes(data.total_received()),
                    fmt_bytes(data.total_transmitted())
                ),
            ));
            interface_rows.push(json!({
                "name": name,
                "mac": data.mac_address().to_string(),
                "addresses": ips,
            }));
        }

        let data = json!({
            "host": host,
            "os": os,
            "kernel": kernel,
            "arch": format!("{}-bit", usize::BITS),
            "cpu": {"cores": cores, "brand": brand, "frequency_mhz": frequency},
            "memory": {
                "total": system.total_memory(),
                "used": system.used_memory(),
                "available": system.available_memory(),
            },
            "uptime_secs": System::uptime(),
            "processes": system.processes().len(),
            "disks": disk_rows,
            "interfaces": interface_rows,
        });

        Ok(out.with_data(data))
    }
}

pub struct ProcessList;

#[async_trait]
impl Module for ProcessList {
    fn meta(&self) -> &'static ModuleMeta {
        &PROCESS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let top = params.u64_or("top", 12).clamp(1, 64) as usize;
        let sort = params.opt("sort").unwrap_or("cpu").to_ascii_lowercase();
        let filter = params.opt("filter").unwrap_or("").to_ascii_lowercase();

        let mut system = System::new();
        system.refresh_processes(ProcessesToUpdate::All, true);

        let mut rows: Vec<_> = system
            .processes()
            .iter()
            .filter(|(_, process)| {
                if filter.is_empty() {
                    return true;
                }
                if process
                    .name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&filter)
                {
                    return true;
                }
                process
                    .exe()
                    .map(|path| {
                        path.display()
                            .to_string()
                            .to_ascii_lowercase()
                            .contains(&filter)
                    })
                    .unwrap_or(false)
            })
            .collect();

        if sort == "memory" {
            rows.sort_by(|a, b| b.1.memory().cmp(&a.1.memory()));
        } else {
            rows.sort_by(|a, b| {
                b.1.cpu_usage()
                    .partial_cmp(&a.1.cpu_usage())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        }

        let mut out = ModuleOutput::new();
        let total = system.processes().len();
        out.push(Finding::info("processes", total.to_string()));
        out.note(format!(
            "sorted by {sort}; showing {} of {total}",
            rows.len().min(top)
        ));

        let mut data_rows = Vec::new();
        for (pid, process) in rows.iter().take(top) {
            let exe = process
                .exe()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "-".to_string());
            out.push(Finding::info(
                format!("{} [{pid}]", process.name().to_string_lossy()),
                format!(
                    "cpu {:>5.1}%  mem {:>9}  {}",
                    process.cpu_usage(),
                    fmt_bytes(process.memory()),
                    exe
                ),
            ));
            data_rows.push(json!({
                "pid": pid.to_string(),
                "name": process.name().to_string_lossy(),
                "cpu_percent": process.cpu_usage(),
                "memory_bytes": process.memory(),
                "exe": exe,
            }));
        }

        Ok(out.with_data(json!({"total": total, "rows": data_rows})))
    }
}

pub struct SystemAudit;

#[async_trait]
impl Module for SystemAudit {
    fn meta(&self) -> &'static ModuleMeta {
        &AUDIT_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let cfg = ctx.config();
        let paths = AppPaths::resolve();
        let mut out = ModuleOutput::new();

        // 1. Binaries executing from temporary directories.
        let mut system = System::new();
        system.refresh_processes(ProcessesToUpdate::All, true);
        let temp_root = std::env::temp_dir();
        let temp_canonical = temp_root
            .canonicalize()
            .unwrap_or_else(|_| temp_root.clone());
        let mut temp_processes: Vec<String> = Vec::new();
        for (pid, process) in system.processes() {
            let Some(exe) = process.exe() else { continue };
            let looks_temporary = exe.starts_with(&temp_root)
                || exe.starts_with(&temp_canonical)
                || exe
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("\\temp\\")
                || exe.to_string_lossy().to_ascii_lowercase().contains("/tmp/");
            if looks_temporary {
                temp_processes.push(format!("{} [{pid}]", process.name().to_string_lossy()));
            }
        }
        if temp_processes.is_empty() {
            out.push(Finding::ok(
                "temp-directory processes",
                "none observed in the current process table",
            ));
        } else {
            out.push(Finding::high(
                "temp-directory processes",
                format!(
                    "{} observed: {}",
                    temp_processes.len(),
                    temp_processes
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        ctx.check()?;

        // 2. Configuration file permissions.
        match std::fs::metadata(&paths.config) {
            Ok(metadata) => {
                let mut detail = format!("{} bytes", metadata.len());
                if metadata.permissions().readonly() {
                    detail.push_str(", read-only");
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = metadata.permissions().mode() & 0o777;
                    detail.push_str(&format!(", mode {mode:o}"));
                    if mode & 0o077 != 0 {
                        out.push(Finding::warn(
                            "config permissions",
                            format!(
                                "{} is group/world accessible ({mode:o})",
                                paths.config.display()
                            ),
                        ));
                    }
                }
                out.push(Finding::info(
                    "config file",
                    format!("{} — {detail}", paths.config.display()),
                ));
            }
            Err(err) => out.push(Finding::info(
                "config file",
                format!("{} — not readable ({err})", paths.config.display()),
            )),
        }

        // 3. PATH hygiene: empty or relative entries resolve against the working directory.
        if let Some(path_value) = std::env::var_os("PATH") {
            let separator = if cfg!(windows) { ';' } else { ':' };
            let entries: Vec<String> = path_value
                .to_string_lossy()
                .split(separator)
                .map(str::to_string)
                .collect();
            let suspicious: Vec<&String> = entries
                .iter()
                .filter(|entry| entry.trim().is_empty() || entry.trim() == ".")
                .collect();
            if suspicious.is_empty() {
                out.push(Finding::ok(
                    "PATH",
                    format!("{} entries, none empty or relative", entries.len()),
                ));
            } else {
                out.push(Finding::warn(
                    "PATH",
                    format!(
                        "{} empty/relative entries of {} — current-directory lookup is enabled",
                        suspicious.len(),
                        entries.len()
                    ),
                ));
            }
        }

        // 4. Secret-like environment variable names (values are never stored or returned).
        let sensitive_names: Vec<String> = std::env::vars()
            .map(|(name, _value)| name)
            .filter(|name| {
                let upper = name.to_ascii_uppercase();
                ["TOKEN", "SECRET", "PASSWORD", "API_KEY", "PRIVATE_KEY"]
                    .iter()
                    .any(|needle| upper.contains(needle))
            })
            .collect();
        out.push(Finding::info(
            "secret-like env names",
            format!(
                "{} present (names only; values discarded)",
                sensitive_names.len()
            ),
        ));

        // 5. Local listener inventory, loopback only.
        if params.bool_or("probe_loopback", true) {
            let spec = params.list("ports").join(",");
            let spec = if spec.is_empty() {
                "22,80,135,139,445,3389,5900,6379,8080,8443".to_string()
            } else {
                spec
            };
            let ports = crate::net::scan::parse_ports(&spec, cfg.max_scan_ports)?;
            let auth = ctx.authorize("127.0.0.1")?;
            ctx.info(format!("probing {} loopback ports", ports.len()));
            let hits = crate::net::scan::scan(
                "127.0.0.1",
                &auth.addresses,
                &ports,
                Duration::from_millis(cfg.connect_timeout_ms),
                cfg.max_scan_concurrency.min(16),
                &ctx.cancel_token(),
                Some(ctx),
            )
            .await?;
            if hits.is_empty() {
                out.push(Finding::ok(
                    "loopback listeners",
                    "none of the probed ports answered",
                ));
            } else {
                for hit in hits.iter() {
                    out.push(Finding::warn(
                        format!("localhost:{}", hit.port),
                        format!(
                            "listening ({}, {} in {}{})",
                            crate::net::scan::service_name(hit.port),
                            "local",
                            fmt_duration(hit.latency),
                            hit.banner
                                .as_ref()
                                .map(|banner| format!(" — banner: {banner}"))
                                .unwrap_or_default()
                        ),
                    ));
                }
            }
        } else {
            out.push(Finding::info("loopback listeners", "probe disabled"));
        }

        ctx.check()?;
        out.push(Finding::info(
            "data directory",
            paths.root.display().to_string(),
        ));
        out.note("values of environment variables are discarded, never logged or exported");

        let data = json!({
            "temp_processes": temp_processes,
            "config_path": paths.config.display().to_string(),
            "sensitive_env_names": sensitive_names.len(),
        });
        Ok(out.with_data(data))
    }
}
