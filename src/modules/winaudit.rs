//! Windows host-audit modules: services and autoruns, security posture, event
//! log triage and a bounded ICMP route trace.
//!
//! Everything here is read-only. Registry values are read with `winreg`, event
//! logs through `wevtapi`, and the route trace through `iphlpapi` — no external
//! commands, no writes, no service control, no packet flooding.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::truncate;

// ---------------------------------------------------------------------------
// registry helpers
// ---------------------------------------------------------------------------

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
    decode_string(&raw.bytes)
}

fn read_u32(key: &RegKey, name: &str) -> Option<u32> {
    key.get_value::<u32, _>(name).ok()
}

fn open(root: RegKey, path: &str) -> Option<RegKey> {
    root.open_subkey_with_flags(path, KEY_READ).ok()
}

/// Expands `%NAME%` references so paths can be classified.
fn expand_env(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let chars: Vec<char> = value.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '%' {
            if let Some(end) = chars[index + 1..].iter().position(|ch| *ch == '%') {
                let name: String = chars[index + 1..index + 1 + end].iter().collect();
                if let Some(resolved) = std::env::var_os(&name) {
                    out.push_str(&resolved.to_string_lossy());
                    index += end + 2;
                    continue;
                }
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn lower_path(value: &str) -> String {
    expand_env(value).replace('/', "\\").to_ascii_lowercase()
}

fn looks_user_writable(path: &str) -> bool {
    let lower = lower_path(path);
    [
        "\\users\\",
        "\\temp\\",
        "\\appdata\\",
        "\\programdata\\",
        "\\public\\",
        "\\downloads\\",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

// ---------------------------------------------------------------------------
// system.services
// ---------------------------------------------------------------------------

static SERVICES_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "include_microsoft",
        label: "Include Microsoft",
        kind: ParamKind::Bool,
        default: "false",
        help: "List Windows-signed services too; off by default to keep the report readable.",
    },
    ParamSpec {
        key: "max",
        label: "Rows",
        kind: ParamKind::Number,
        default: "24",
        help: "Maximum flagged services and autoruns shown (1-100).",
    },
];

static SERVICES_META: ModuleMeta = ModuleMeta {
    id: "system.services",
    name: "Services & autoruns",
    category: Category::System,
    summary:
        "Enumerates services with start type and image path, plus Run keys and Startup folders.",
    params: &SERVICES_PARAMS,
};

pub struct Services;

#[derive(Clone, Debug)]
struct ServiceRow {
    name: String,
    display: String,
    start: u32,
    image: String,
    interactive: bool,
    reason: Option<&'static str>,
}

fn start_label(start: u32) -> &'static str {
    match start {
        0 => "boot",
        1 => "system",
        2 => "automatic",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    }
}

/// A service is interesting when it starts by itself from a location a normal
/// user (or an installer running as one) can write to, or when its path is not
/// quoted but contains spaces — the classic unquoted-path privilege escalation.
fn classify(start: u32, image: &str, interactive: bool) -> Option<&'static str> {
    if start > 2 {
        return None;
    }
    let trimmed = image.trim();
    let unquoted = !trimmed.starts_with('"') && trimmed.contains(' ');
    if unquoted && trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Some("unquoted path with spaces");
    }
    if looks_user_writable(trimmed) {
        return Some("auto-starts from a user-writable directory");
    }
    if interactive {
        return Some("interactive service (desktop access)");
    }
    None
}

fn system32(path: &str) -> bool {
    let lower = lower_path(path);
    lower.contains("\\windows\\system32\\") || lower.contains("\\windows\\syswow64\\")
}

fn collect_services(include_microsoft: bool) -> Vec<ServiceRow> {
    let mut rows = Vec::new();
    let Some(root) = open(
        RegKey::predef(HKEY_LOCAL_MACHINE),
        "SYSTEM\\CurrentControlSet\\Services",
    ) else {
        return rows;
    };
    for name in root.enum_keys().flatten() {
        let Some(key) = open(
            RegKey::predef(HKEY_LOCAL_MACHINE),
            &format!("SYSTEM\\CurrentControlSet\\Services\\{name}"),
        ) else {
            continue;
        };
        let start = read_u32(&key, "Start").unwrap_or(3);
        let kind = read_u32(&key, "Type").unwrap_or(0);
        let image = read_string(&key, "ImagePath").unwrap_or_default();
        let display = read_string(&key, "DisplayName").unwrap_or_else(|| name.clone());
        let interactive = kind & 0x100 != 0;
        if !include_microsoft && system32(&image) {
            continue;
        }
        let reason = classify(start, &image, interactive);
        rows.push(ServiceRow {
            name,
            display,
            start,
            image,
            interactive,
            reason,
        });
    }
    rows
}

fn autorun_locations() -> Vec<(&'static str, Hive, &'static str)> {
    vec![
        (
            "HKLM Run",
            Hive::Machine,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "HKLM RunOnce",
            Hive::Machine,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
        (
            "HKLM Run (32-bit)",
            Hive::Machine,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "HKCU Run",
            Hive::User,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "HKCU RunOnce",
            Hive::User,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
 (
 "HKLM BHO",
 Hive::Machine,
 "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
 ),
 (
 "HKLM Installer Run",
 Hive::Machine,
 "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Run",
 ),
 (
 "HKCU Installer Run",
 Hive::User,
 "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Run",
 ),
 (
 "HKLM Terminal Server Run",
 Hive::Machine,
 "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
 ),
]
}

fn autoruns() -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    for (label, hive, path) in autorun_locations() {
        let root = match hive {
            Hive::Machine => RegKey::predef(HKEY_LOCAL_MACHINE),
            Hive::User => RegKey::predef(HKEY_CURRENT_USER),
        };
        let Some(key) = open(root, path) else {
            continue;
        };
        for (name, _) in key.enum_values().flatten() {
            if let Some(command) = read_string(&key, &name) {
                rows.push((label.to_string(), name, command));
            }
        }
    }
    for (label, dir) in [
        (
            "Startup (user)",
            std::env::var_os("APPDATA").map(|base| {
                std::path::PathBuf::from(base)
                    .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup")
            }),
        ),
        (
            "Startup (all users)",
            std::env::var_os("PROGRAMDATA").map(|base| {
                std::path::PathBuf::from(base)
                    .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup")
            }),
        ),
    ] {
        let Some(dir) = dir else { continue };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                rows.push((
                    label.to_string(),
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    path.display().to_string(),
                ));
            }
        }
    }
    rows
}

#[async_trait]
impl Module for Services {
    fn meta(&self) -> &'static ModuleMeta {
        &SERVICES_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let include_microsoft = params.bool_or("include_microsoft", false);
        let limit = params.u64_or("max", 24).clamp(1, 100) as usize;

        let services = collect_services(include_microsoft);
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "services",
            format!(
                "{} enumerated (Microsoft services {})",
                services.len(),
                if include_microsoft {
                    "included"
                } else {
                    "hidden"
                }
            ),
        ));

        let automatic = services.iter().filter(|row| row.start == 2).count();
        let flagged: Vec<&ServiceRow> =
            services.iter().filter(|row| row.reason.is_some()).collect();
        out.push(Finding::info(
            "automatic",
            format!("{automatic} start automatically"),
        ));

        if flagged.is_empty() {
            out.push(Finding::ok(
                "service flags",
                "no auto-start service in a user-writable location, no unquoted path",
            ));
        } else {
            for row in flagged.iter().take(limit) {
                out.push(Finding::warn(
                    format!("service {}", truncate(&row.name, 26)),
                    format!(
                        "{} — {} [{}] {}",
                        row.reason.unwrap_or("flag"),
                        start_label(row.start),
                        if row.image.is_empty() {
                            "no image path"
                        } else {
                            "image"
                        },
                        truncate(&expand_env(&row.image), 80)
                    ),
                ));
            }
        }

        ctx.check()?;
        let runs = autoruns();
        out.push(Finding::info("autorun entries", runs.len().to_string()));
        let mut suspicious = 0usize;
        for (location, name, command) in runs.iter() {
            let missing = {
                let expanded = expand_env(command);
                let candidate = expanded.trim_matches('"').split(' ').next().unwrap_or("");
                !candidate.is_empty() && !std::path::Path::new(candidate).exists()
            };
            let risky = looks_user_writable(command);
            if risky || missing {
                suspicious += 1;
                if suspicious <= limit {
                    out.push(if missing {
                        Finding::warn(
                            format!("{location}: {}", truncate(name, 20)),
                            format!("target missing — {}", truncate(command, 80)),
                        )
                    } else {
                        Finding::warn(
                            format!("{location}: {}", truncate(name, 20)),
                            truncate(command, 90),
                        )
                    });
                }
            }
        }
        if suspicious == 0 {
            out.push(Finding::ok(
                "autoruns",
                "all Run entries point at existing, non-user-writable paths",
            ));
        }

        let service_rows: Vec<serde_json::Value> = services
            .iter()
            .take(200)
            .map(|row| {
                json!({
                    "name": row.name,
                    "display": row.display,
                    "start": start_label(row.start),
                    "image": expand_env(&row.image),
                    "interactive": row.interactive,
                    "flag": row.reason,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "service_count": services.len(),
            "automatic": automatic,
            "flagged": flagged.len(),
            "autoruns": runs.len(),
            "suspect_autoruns": suspicious,
            "services": service_rows,
        })))
    }
}

// ---------------------------------------------------------------------------
// system.tasks
// ---------------------------------------------------------------------------

static TASKS_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "max",
        label: "Rows",
        kind: ParamKind::Number,
        default: "40",
        help: "Maximum tasks inspected from the task store (1-400).",
    },
    ParamSpec {
        key: "show_ready",
        label: "Show enabled idle tasks",
        kind: ParamKind::Bool,
        default: "false",
        help: "Also list enabled tasks that match no review rule.",
    },
];

static TASKS_META: ModuleMeta = ModuleMeta {
 id: "system.tasks",
 name: "Scheduled tasks",
 category: Category::System,
 summary: "Reads the task store on disk, resolves each task's action, principal and triggers, and flags tasks that run from user-writable paths.",
 params: &TASKS_PARAMS,
};

pub struct ScheduledTasks;

#[derive(Clone, Debug)]
struct TaskRow {
    path: String,
    uri: String,
    author: String,
    enabled: bool,
    user: String,
    run_level: String,
    logon_type: String,
    command: String,
    arguments: String,
    triggers: Vec<String>,
    hidden: bool,
}

fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search = 0usize;
    while let Some(offset) = xml[search..].find(&open) {
        let start = search + offset;
        let after = start + open.len();
        let next = xml[after..].chars().next()?;
        if next != '>' && !next.is_whitespace() {
            search = after;
            continue;
        }
        let open_end = xml[after..].find('>')? + after;
        let content = open_end + 1;
        let end = xml[content..].find(&close)? + content;
        return Some(xml[content..end].trim());
    }
    None
}

fn text_of(xml: &str, tag: &str) -> String {
    element(xml, tag).map(xml_unescape).unwrap_or_default()
}

fn task_triggers(xml: &str) -> Vec<String> {
    let mut found = Vec::new();
    for tag in [
        "BootTrigger",
        "LogonTrigger",
        "RegistrationTrigger",
        "TimeTrigger",
        "DailyTrigger",
        "WeeklyTrigger",
        "MonthlyTrigger",
        "IdleTrigger",
        "EventTrigger",
        "SessionStateChangeTrigger",
        "CalendarTrigger",
    ] {
        if xml.contains(&format!("<{tag}")) {
            found.push(tag.trim_end_matches("Trigger").to_string());
        }
    }
    found
}

fn collect_tasks(limit: usize) -> Vec<TaskRow> {
    let mut rows = Vec::new();
    let system_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("C:\\Windows"));
    let root = system_root.join("System32\\Tasks");
    let mut stack = vec![root.clone()];
    let mut inspected = 0usize;
    while let Some(dir) = stack.pop() {
        if inspected >= limit {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if inspected >= limit {
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(xml) = std::fs::read_to_string(&path) else {
                continue;
            };
            inspected += 1;
            let relative = path
                .strip_prefix(&root)
                .map(|rest| rest.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            let uri = format!("\\{}", relative.replace('/', "\\"));
            let principal = element(&xml, "Principals").unwrap_or("");
            let principal_block = element(principal, "Principal").unwrap_or(principal);
            let settings = element(&xml, "Settings").unwrap_or("");
            let actions = element(&xml, "Actions").unwrap_or("");
            let first_exec = actions
                .split_once("<Exec>")
                .map(|(_, rest)| format!("<Exec>{rest}"))
                .unwrap_or_default();
            let exec = element(&first_exec, "Exec").unwrap_or("");
            rows.push(TaskRow {
                path: path.display().to_string(),
                uri,
                author: text_of(&xml, "Author"),
                enabled: !text_of(settings, "Enabled").eq_ignore_ascii_case("false"),
                user: text_of(principal_block, "UserId"),
                run_level: text_of(principal_block, "RunLevel"),
                logon_type: text_of(principal_block, "LogonType"),
                command: text_of(exec, "Command"),
                arguments: text_of(exec, "Arguments"),
                triggers: task_triggers(&xml),
                hidden: text_of(settings, "Hidden").eq_ignore_ascii_case("true"),
            });
        }
    }
    rows
}

fn explain_task(row: &TaskRow) -> Option<&'static str> {
    let command = expand_env(&row.command);
    if command.is_empty() {
        return Some("no executable action recorded");
    }
    if looks_user_writable(&row.command) {
        return Some("runs from a user-writable directory");
    }
    let candidate = command.trim_matches('"').split(' ').next().unwrap_or("");
    if !candidate.is_empty() && !std::path::Path::new(candidate).exists() {
        return Some("action executable is missing on disk");
    }
    if row.hidden {
        return Some("task is hidden from the task scheduler UI");
    }
    if row.run_level.eq_ignore_ascii_case("HighestAvailable")
        && row.logon_type.eq_ignore_ascii_case("InteractiveToken")
    {
        return Some("elevated task bound to an interactive logon token");
    }
    None
}

#[async_trait]
impl Module for ScheduledTasks {
    fn meta(&self) -> &'static ModuleMeta {
        &TASKS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let limit = params.u64_or("max", 40).clamp(1, 400) as usize;
        let show_ready = params.bool_or("show_ready", false);
        let rows = collect_tasks(limit);
        let mut out = ModuleOutput::new();
        if rows.is_empty() {
            out.push(Finding::warn(
                "task store",
                "no task definition was readable under System32\\Tasks",
            ));
            out.note("the task store is usually readable by administrators only");
            return Ok(out.with_data(json!({ "task_count": 0, "tasks": [] })));
        }
        let enabled = rows.iter().filter(|row| row.enabled).count();
        let mut flagged = 0usize;
        out.push(Finding::info(
            "task store",
            format!("{} definition(s) read · {enabled} enabled", rows.len()),
        ));
        let mut listed = 0usize;
        for row in rows.iter() {
            ctx.check()?;
            let reason = explain_task(row);
            if reason.is_none() && (!show_ready || !row.enabled) {
                continue;
            }
            if let Some(reason) = reason {
                flagged += 1;
                if listed < limit {
                    listed += 1;
                    out.push(if row.enabled {
                        Finding::warn(format!("task {}", truncate(&row.uri, 60)), reason)
                    } else {
                        Finding::info(format!("task {}", truncate(&row.uri, 60)), reason)
                    });
                }
                continue;
            }
            if show_ready && listed < limit {
                listed += 1;
                out.push(Finding::ok(
                    format!("task {}", truncate(&row.uri, 60)),
                    format!(
                        "{} · {}",
                        if row.triggers.is_empty() {
                            "no trigger".to_string()
                        } else {
                            row.triggers.join("+")
                        },
                        truncate(&expand_env(&row.command), 60)
                    ),
                ));
            }
        }
        if flagged == 0 {
            out.push(Finding::ok(
                "task actions",
                "no task runs from a missing or user-writable path",
            ));
        }
        out.push(Finding::info(
            "flags",
            format!("{flagged} task(s) matched a review rule"),
        ));
        out.note(
            "read-only parse of task XML; tasks are never created, modified, started or stopped",
        );

        let data: Vec<serde_json::Value> = rows
            .iter()
            .take(200)
            .map(|row| {
                json!({
                "uri": row.uri,
                "file": row.path,
                "author": row.author,
                "enabled": row.enabled,
                "user": row.user,
                "run_level": row.run_level,
                "logon_type": row.logon_type,
                "command": expand_env(&row.command),
                "arguments": truncate(&row.arguments, 200),
                "triggers": row.triggers,
                "hidden": row.hidden,
                "flag": explain_task(row),
                })
            })
            .collect();
        Ok(out.with_data(json!({
        "task_count": rows.len(),
        "enabled": enabled,
        "flagged": flagged,
        "tasks": data,
        })))
    }
}

// ---------------------------------------------------------------------------
// system.posture
// ---------------------------------------------------------------------------

static POSTURE_META: ModuleMeta = ModuleMeta {
    id: "system.posture",
    name: "Security posture",
    category: Category::System,
    summary: "Reads patch level, update packages, Defender policy, firewall profiles, UAC, RDP, SMB1 and credential settings from the registry.",
    params: &[],
};

pub struct Posture;

struct Switch {
    label: &'static str,
    path: &'static str,
    hive: Hive,
    value: &'static str,
    /// Value that means "hardened".
    secure: u32,
    high_when_insecure: bool,
    detail: &'static str,
}

#[derive(Clone, Copy)]
enum Hive {
    Machine,
    User,
}

fn posture_switches() -> Vec<Switch> {
    vec![
        Switch {
            label: "UAC",
            path: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            hive: Hive::Machine,
            value: "EnableLUA",
            secure: 1,
            high_when_insecure: true,
            detail: "LUA disabled lets applications elevate without consent",
        },
        Switch {
            label: "RDP",
            path: "SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
            hive: Hive::Machine,
            value: "fDenyTSConnections",
            secure: 1,
            high_when_insecure: true,
            detail: "Remote Desktop accepts connections",
        },
        Switch {
            label: "SMB1",
            path: "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
            hive: Hive::Machine,
            value: "SMB1",
            secure: 0,
            high_when_insecure: true,
            detail: "SMBv1 is enabled (legacy, wormable)",
        },
        Switch {
            label: "WDigest credentials",
            path: "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
            hive: Hive::Machine,
            value: "UseLogonCredential",
            secure: 0,
            high_when_insecure: true,
            detail: "plaintext credentials may be cached in memory",
        },
        Switch {
            label: "LSA protection",
            path: "SYSTEM\\CurrentControlSet\\Control\\Lsa",
            hive: Hive::Machine,
            value: "RunAsPPL",
            secure: 1,
            high_when_insecure: false,
            detail: "lsass is not a protected process",
        },
        Switch {
            label: "Defender antispyware",
            path: "SOFTWARE\\Microsoft\\Windows Defender",
            hive: Hive::Machine,
            value: "DisableAntiSpyware",
            secure: 0,
            high_when_insecure: true,
            detail: "Defender reports itself disabled",
        },
        Switch {
            label: "Defender real-time",
            path: "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
            hive: Hive::Machine,
            value: "DisableRealtimeMonitoring",
            secure: 0,
            high_when_insecure: true,
            detail: "real-time monitoring is off",
        },
        Switch {
            label: "Defender policy",
            path: "SOFTWARE\\Policies\\Microsoft\\Windows Defender",
            hive: Hive::Machine,
            value: "DisableAntiSpyware",
            secure: 0,
            high_when_insecure: true,
            detail: "group policy disables Defender",
        },
    ]
}

fn firewall_profile(name: &str) -> Option<u32> {
    let key = open(
        RegKey::predef(HKEY_LOCAL_MACHINE),
        &format!(
            "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\{name}"
        ),
    )?;
    read_u32(&key, "EnableFirewall")
}

fn extract_kb(name: &str) -> Option<String> {
    let upper = name.to_ascii_uppercase();
    let start = upper.find("KB")? + 2;
    let digits: String = upper[start..]
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.len() < 4 {
        return None;
    }
    Some(format!("KB{digits}"))
}

fn hotfix_ids(ctx: &ModuleContext) -> Result<Vec<String>> {
    let Some(packages) = open(
        RegKey::predef(HKEY_LOCAL_MACHINE),
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages",
    ) else {
        return Ok(Vec::new());
    };
    let mut ids = std::collections::BTreeSet::new();
    for name in packages
        .enum_keys()
        .filter_map(std::result::Result::ok)
        .take(4000)
    {
        ctx.check()?;
        if let Some(kb) = extract_kb(&name) {
            ids.insert(kb);
        }
    }
    Ok(ids.into_iter().collect())
}

#[async_trait]
impl Module for Posture {
    fn meta(&self) -> &'static ModuleMeta {
        &POSTURE_META
    }

    async fn run(&self, ctx: &ModuleContext, _params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let mut out = ModuleOutput::new();

        if let Some(version) = open(
            RegKey::predef(HKEY_LOCAL_MACHINE),
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        ) {
            let product = read_string(&version, "ProductName").unwrap_or_else(|| "Windows".into());
            let display = read_string(&version, "DisplayVersion").unwrap_or_else(|| "?".into());
            let build = read_string(&version, "CurrentBuild").unwrap_or_else(|| "?".into());
            let ubr = read_u32(&version, "UBR").unwrap_or(0);
            out.push(Finding::info(
                "patch level",
                format!("{product} {display} · build {build}.{ubr}"),
            ));
            out.note("build.UBR is the installed revision; compare it with the vendor advisory for the update level");
        } else {
            out.push(Finding::warn(
                "patch level",
                "CurrentVersion key not readable",
            ));
        }

        let hotfixes = hotfix_ids(ctx)?;
        if hotfixes.is_empty() {
            out.push(Finding::info(
                "update packages",
                "no KB package names were readable",
            ));
        } else {
            out.push(Finding::info(
                "update packages",
                format!(
                    "{} distinct KB package(s) in the component store",
                    hotfixes.len()
                ),
            ));
            out.push(Finding::info(
                "latest packages",
                hotfixes
                    .iter()
                    .rev()
                    .take(8)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
            out.note("component-store packages are evidence of servicing, not a guarantee that every package is currently installed");
        }
        if false {
        } else {
            out.push(Finding::warn(
                "patch level",
                "CurrentVersion key not readable",
            ));
        }

        for profile in ["DomainProfile", "StandardProfile", "PublicProfile"] {
            match firewall_profile(profile) {
                Some(0) => out.push(Finding::high(format!("firewall {profile}"), "disabled")),
                Some(_) => out.push(Finding::ok(format!("firewall {profile}"), "enabled")),
                None => out.push(Finding::info(
                    format!("firewall {profile}"),
                    "value not present (default applies)",
                )),
            }
        }

        let mut insecure = 0usize;
        for switch in posture_switches() {
            ctx.check()?;
            let root = match switch.hive {
                Hive::Machine => RegKey::predef(HKEY_LOCAL_MACHINE),
                Hive::User => RegKey::predef(HKEY_CURRENT_USER),
            };
            let Some(key) = open(root, switch.path) else {
                if switch.label == "LSA protection" {
                    out.push(Finding::warn(switch.label, switch.detail));
                } else {
                    out.push(Finding::info(switch.label, "not configured"));
                }
                continue;
            };
            let Some(value) = read_u32(&key, switch.value) else {
                if switch.label == "LSA protection" {
                    out.push(Finding::warn(switch.label, switch.detail));
                } else {
                    out.push(Finding::info(switch.label, "not configured"));
                }
                continue;
            };
            if value == switch.secure {
                out.push(Finding::ok(switch.label, "hardened setting in place"));
            } else {
                insecure += 1;
                let finding = if switch.high_when_insecure {
                    Finding::high(switch.label, switch.detail)
                } else {
                    Finding::warn(switch.label, switch.detail)
                };
                out.push(finding);
            }
        }

        out.push(if insecure == 0 {
            Finding::ok("summary", "every checked control is in its hardened state")
        } else {
            Finding::warn(
                "summary",
                format!("{insecure} control(s) are in a weaker state than recommended"),
            )
        });

        Ok(out.with_data(json!({
            "insecure_controls": insecure,
        "hotfix_count": hotfixes.len(),
        "hotfixes": hotfixes,
            "firewall": {
                "domain": firewall_profile("DomainProfile"),
                "private": firewall_profile("StandardProfile"),
                "public": firewall_profile("PublicProfile"),
            },
        })))
    }
}

// ---------------------------------------------------------------------------
// system.events
// ---------------------------------------------------------------------------

static EVENTS_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "hours",
        label: "Window (hours)",
        kind: ParamKind::Number,
        default: "24",
        help: "How far back to read; 1-168.",
    },
    ParamSpec {
        key: "max",
        label: "Samples",
        kind: ParamKind::Number,
        default: "8",
        help: "Recent error/critical events shown per channel (1-40).",
    },
];

static EVENTS_META: ModuleMeta = ModuleMeta {
    id: "system.events",
    name: "Event log triage",
    category: Category::System,
    summary:
        "Summarises error and critical events from the System, Application and Security channels.",
    params: &EVENTS_PARAMS,
};

pub struct EventTriage;

type EvtHandle = isize;
const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;

#[link(name = "wevtapi")]
extern "system" {
    fn EvtQuery(session: EvtHandle, path: *const u16, query: *const u16, flags: u32) -> EvtHandle;
    fn EvtNext(
        result_set: EvtHandle,
        events: *mut EvtHandle,
        size: u32,
        timeout: u32,
        flags: u32,
        returned: *mut u32,
    ) -> i32;
    fn EvtRender(
        context: EvtHandle,
        fragment: EvtHandle,
        flags: u32,
        buffer_size: u32,
        buffer: *mut u8,
        buffer_used: *mut u32,
        property_count: *mut u32,
    ) -> i32;
    fn EvtClose(object: EvtHandle) -> i32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[derive(Clone, Debug, PartialEq)]
struct EventRow {
    provider: String,
    event_id: u32,
    level: u32,
    record_id: u64,
    time: String,
}

fn xml_between<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

fn provider_name(xml: &str) -> Option<&str> {
    let marker = "<Provider Name=\"";
    let start = xml.find(marker)? + marker.len();
    let end = xml[start..].find('"')? + start;
    Some(&xml[start..end])
}

fn record_time(xml: &str) -> Option<&str> {
    let marker = "<TimeCreated SystemTime=\"";
    let start = xml.find(marker)? + marker.len();
    let end = xml[start..].find('"')? + start;
    Some(&xml[start..end])
}

fn parse_event(xml: &str) -> Option<EventRow> {
    Some(EventRow {
        provider: provider_name(xml).unwrap_or("unknown").to_string(),
        event_id: xml_between(xml, "EventID")?.trim().parse().ok()?,
        level: xml_between(xml, "Level")
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(4),
        record_id: xml_between(xml, "EventRecordID")
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0),
        time: record_time(xml).unwrap_or("-").to_string(),
    })
}

/// Reads at most `limit` events from one channel. The caller keeps the handles.
fn read_channel(
    channel: &str,
    query: &str,
    limit: usize,
) -> std::result::Result<Vec<EventRow>, String> {
    let channel_w = wide(channel);
    let query_w = wide(query);
    let mut rows = Vec::new();
    unsafe {
        let session = EvtQuery(
            0,
            channel_w.as_ptr(),
            query_w.as_ptr(),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
        );
        if session == 0 {
            return Err(format!(
                "EvtQuery failed for {channel} (Windows error {})",
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            ));
        }
        let mut buffer = vec![0u8; 128 * 1024];
        loop {
            if rows.len() >= limit {
                break;
            }
            let mut handles: [EvtHandle; 8] = [0; 8];
            let mut returned = 0u32;
            let ok = EvtNext(session, handles.as_mut_ptr(), 8, 0, 0, &mut returned);
            if ok == 0 || returned == 0 {
                break;
            }
            for handle in handles.iter().take(returned as usize) {
                let mut used = 0u32;
                let mut properties = 0u32;
                let rendered = EvtRender(
                    0,
                    *handle,
                    EVT_RENDER_EVENT_XML,
                    buffer.len() as u32,
                    buffer.as_mut_ptr(),
                    &mut used,
                    &mut properties,
                );
                if rendered != 0 {
                    // EvtRender returns the XML as UTF-16LE.
                    let end = (used as usize).min(buffer.len());
                    if let Some(text) = decode_string(&buffer[..end]) {
                        if let Some(row) = parse_event(&text) {
                            rows.push(row);
                        }
                    }
                }
                EvtClose(*handle);
            }
        }
        EvtClose(session);
    }
    Ok(rows)
}

fn event_query(hours: u64) -> String {
    let window = hours.saturating_mul(3_600_000);
    format!("*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= {window}]]]")
}

#[async_trait]
impl Module for EventTriage {
    fn meta(&self) -> &'static ModuleMeta {
        &EVENTS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let hours = params.u64_or("hours", 24).clamp(1, 168);
        let limit = params.u64_or("max", 8).clamp(1, 40) as usize;
        let query = event_query(hours);

        let mut out = ModuleOutput::new();
        out.push(Finding::info("window", format!("last {hours} hour(s)")));

        // Security events need administrator rights; a refusal is expected and reported.
        let channels = [("System", true), ("Application", true), ("Security", false)];
        let mut totals: Vec<serde_json::Value> = Vec::new();
        for (channel, required) in channels {
            ctx.check()?;
            match read_channel(channel, &query, limit.max(8)) {
                Ok(rows) => {
                    let mut counts: Vec<(String, u32, usize)> = Vec::new();
                    for row in rows.iter() {
                        match counts.iter_mut().find(|(provider, id, _)| {
                            provider == &row.provider && *id == row.event_id
                        }) {
                            Some(entry) => entry.2 += 1,
                            None => counts.push((row.provider.clone(), row.event_id, 1)),
                        }
                    }
                    counts.sort_by(|a, b| b.2.cmp(&a.2));
                    out.push(Finding::info(
                        format!("{channel} channel"),
                        format!("{} error/critical event(s)", rows.len()),
                    ));
                    for (provider, id, count) in counts.iter().take(6) {
                        out.push(Finding::warn(
                            format!("{provider} / {id}"),
                            format!("{count} event(s)"),
                        ));
                    }
                    for row in rows.iter().take(limit) {
                        out.push(Finding::info(
                            format!("{} #{}", truncate(&row.provider, 22), row.event_id),
                            format!(
                                "level {} · record {} · {}",
                                row.level,
                                row.record_id,
                                truncate(&row.time, 24)
                            ),
                        ));
                    }
                    totals.push(json!({
                        "channel": channel,
                        "events": rows.len(),
                        "groups": counts.iter().take(6).map(|(p, id, count)| json!({
                            "provider": p, "event_id": id, "count": count
                        })).collect::<Vec<_>>(),
                    }));
                }
                Err(err) => {
                    if required {
                        out.push(Finding::warn(format!("{channel} channel"), err));
                    } else {
                        out.push(Finding::info(
                            format!("{channel} channel"),
                            "not readable without administrator rights",
                        ));
                    }
                }
            }
        }

        out.note("triage only: event IDs are reported for correlation, not interpreted as proof of compromise");
        Ok(out.with_data(json!({ "hours": hours, "channels": totals })))
    }
}

// ---------------------------------------------------------------------------
// network.route
// ---------------------------------------------------------------------------

static ROUTE_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "host",
        label: "Destination",
        kind: ParamKind::Text,
        default: "",
        help: "Hostname or address; must be in the authorized scope.",
    },
    ParamSpec {
        key: "max_hops",
        label: "Max hops",
        kind: ParamKind::Number,
        default: "16",
        help: "1-30. Two probes per hop, 800 ms timeout.",
    },
];

static ROUTE_META: ModuleMeta = ModuleMeta {
    id: "network.route",
    name: "Route trace",
    category: Category::Network,
    summary: "Walks the path to an authorized host with TTL-limited ICMP echoes and reports per-hop latency.",
    params: &ROUTE_PARAMS,
};

pub struct RouteTrace;

#[repr(C)]
#[derive(Clone, Copy)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[repr(C)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut u8,
    options: IpOptionInformation,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> isize;
    fn IcmpCloseHandle(handle: isize) -> i32;
    fn IcmpSendEcho(
        handle: isize,
        destination: u32,
        request_data: *const u8,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut u8,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

fn ipv4_to_wire(address: std::net::Ipv4Addr) -> u32 {
    u32::from_le_bytes(address.octets())
}

fn wire_to_ipv4(value: u32) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from(value.to_le_bytes())
}

struct Hop {
    ttl: u8,
    address: Option<std::net::Ipv4Addr>,
    rtt_ms: Option<u32>,
    reached: bool,
}

fn probe(handle: isize, destination: u32, ttl: u8, timeout_ms: u32) -> Hop {
    let payload = *b"LULZ-route-probe";
    let options = IpOptionInformation {
        ttl,
        tos: 0,
        flags: 0,
        options_size: 0,
        options_data: std::ptr::null_mut(),
    };
    let mut reply = vec![0u8; 1024];
    let count = unsafe {
        IcmpSendEcho(
            handle,
            destination,
            payload.as_ptr(),
            payload.len() as u16,
            &options,
            reply.as_mut_ptr(),
            reply.len() as u32,
            timeout_ms,
        )
    };
    if count == 0 {
        return Hop {
            ttl,
            address: None,
            rtt_ms: None,
            reached: false,
        };
    }
    let echo = unsafe { &*(reply.as_ptr() as *const IcmpEchoReply) };
    let address = wire_to_ipv4(echo.address);
    Hop {
        ttl,
        address: Some(address),
        rtt_ms: if echo.status == 0 {
            Some(echo.round_trip_time)
        } else {
            None
        },
        reached: echo.status == 0 && echo.address == destination,
    }
}

#[async_trait]
impl Module for RouteTrace {
    fn meta(&self) -> &'static ModuleMeta {
        &ROUTE_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let host = params.str("host")?.trim().to_string();
        if host.is_empty() {
            return Err(Error::bad("host", "a destination host is required"));
        }
        let max_hops = params.u64_or("max_hops", 16).clamp(1, 30) as u8;
        let _cfg = ctx.config();
        let auth = ctx.authorize(&host)?;

        let Some(destination) = auth.addresses.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        }) else {
            return Err(Error::bad(
                "host",
                "route tracing needs an IPv4 destination (ICMP echo is IPv4 only here)",
            ));
        };

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "destination",
            format!("{host} → {destination}"),
        ));
        out.note(
            "two TTL-limited ICMP echoes per hop, 800 ms timeout, no payload beyond a probe tag",
        );

        let handle = unsafe { IcmpCreateFile() };
        if handle == 0 || handle == -1 {
            return Err(Error::other(
                "IcmpCreateFile failed; ICMP may be blocked by policy",
            ));
        }

        let destination_wire = ipv4_to_wire(destination);
        let timeout_ms: u32 = Duration::from_millis(800).as_millis() as u32;
        let mut hops: Vec<Hop> = Vec::new();
        for ttl in 1..=max_hops {
            if ctx.check().is_err() {
                break;
            }
            let first = probe(handle, destination_wire, ttl, timeout_ms / 2);
            let second = probe(handle, destination_wire, ttl, timeout_ms / 2);
            let reached = first.reached || second.reached;
            let address = first.address.or(second.address);
            let rtt = match (first.rtt_ms, second.rtt_ms) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            let hop = Hop {
                ttl,
                address,
                rtt_ms: rtt,
                reached,
            };
            let label = match (hop.address, hop.rtt_ms) {
                (Some(address), Some(rtt)) => format!("{address} · {rtt} ms"),
                (Some(address), None) => format!("{address} · no echo reply"),
                (None, _) => "* * * (no reply)".to_string(),
            };
            out.push(if hop.reached {
                Finding::ok(format!("hop {}", hop.ttl), label)
            } else {
                Finding::info(format!("hop {}", hop.ttl), label)
            });
            hops.push(hop);
            if reached {
                break;
            }
        }
        unsafe {
            IcmpCloseHandle(handle);
        }

        let reached = hops.iter().any(|hop| hop.reached);
        let responded = hops.iter().filter(|hop| hop.address.is_some()).count();
        if reached {
            out.push(Finding::ok(
                "result",
                format!("destination reached in {} hop(s)", hops.len()),
            ));
        } else {
            out.push(Finding::warn(
                "result",
                format!(
                    "destination not reached within {max_hops} hops ({responded} hop(s) answered)"
                ),
            ));
        }

        Ok(out.with_data(json!({
            "host": host,
            "destination": destination.to_string(),
            "reached": reached,
            "hops": hops.iter().map(|hop| json!({
                "ttl": hop.ttl,
                "address": hop.address.map(|address| address.to_string()),
                "rtt_ms": hop.rtt_ms,
                "reached": hop.reached,
            })).collect::<Vec<_>>(),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_service_start_types() {
        assert_eq!(start_label(2), "automatic");
        assert_eq!(start_label(4), "disabled");
        assert_eq!(
            classify(2, "\"C:\\Program Files\\App\\svc.exe\"", false),
            None
        );
        assert_eq!(
            classify(2, "C:\\Program Files\\My App\\svc.exe", false),
            Some("unquoted path with spaces")
        );
        assert_eq!(
            classify(2, "C:\\Users\\Public\\run.exe", false),
            Some("auto-starts from a user-writable directory")
        );
        assert_eq!(classify(3, "C:\\Users\\Public\\run.exe", false), None);
    }

    #[test]
    fn expands_percent_variables() {
        std::env::set_var("LULZ_TEST_ROOT", "C:\\Windows");
        assert_eq!(
            expand_env("%LULZ_TEST_ROOT%\\System32"),
            "C:\\Windows\\System32"
        );
        assert_eq!(expand_env("no variables"), "no variables");
        assert_eq!(expand_env("%"), "%");
    }

    #[test]
    fn parses_event_xml() {
        let xml = r#"<Event><System><Provider Name="Service Control Manager"/><EventID>7031</EventID><Level>2</Level><TimeCreated SystemTime="2026-12-02T10:00:00.0000000Z"/><EventRecordID>9182</EventRecordID></System></Event>"#;
        let row = parse_event(xml).expect("event");
        assert_eq!(row.provider, "Service Control Manager");
        assert_eq!(row.event_id, 7031);
        assert_eq!(row.level, 2);
        assert_eq!(row.record_id, 9182);
        assert!(row.time.starts_with("2026-12-02"));
    }

    #[test]
    fn builds_a_bounded_query() {
        let query = event_query(24);
        assert!(query.contains("timediff(@SystemTime) <= 86400000"));
        assert!(query.contains("Level=1 or Level=2"));
    }

    #[test]
    fn wire_order_round_trips() {
        let address = std::net::Ipv4Addr::new(192, 168, 1, 10);
        assert_eq!(wire_to_ipv4(ipv4_to_wire(address)), address);
    }
}

#[cfg(test)]
mod task_tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>CONTOSO\admin</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Hidden>false</Hidden>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\ProgramData\tool.exe</Command>
      <Arguments>-quiet &amp; --now</Arguments>
    </Exec>
  </Actions>
</Task>"#;

    #[test]
    fn parses_task_xml() {
        assert_eq!(text_of(SAMPLE, "Author"), "");
        let principals = element(SAMPLE, "Principals").unwrap_or("");
        let principal = element(principals, "Principal").unwrap_or("");
        assert_eq!(text_of(principal, "RunLevel"), "HighestAvailable");
        assert_eq!(text_of(principal, "LogonType"), "InteractiveToken");
        let settings = element(SAMPLE, "Settings").unwrap_or("");
        assert_eq!(text_of(settings, "Enabled"), "true");
        let actions = element(SAMPLE, "Actions").unwrap_or("");
        let exec = element(actions, "Exec").unwrap_or("");
        assert_eq!(text_of(exec, "Command"), "C:\\ProgramData\\tool.exe");
        assert_eq!(text_of(exec, "Arguments"), "-quiet & --now");
        assert_eq!(task_triggers(SAMPLE), vec!["Logon".to_string()]);
    }

    #[test]
    fn flags_user_writable_actions() {
        let row = TaskRow {
            path: String::new(),
            uri: "\\Demo".to_string(),
            author: String::new(),
            enabled: true,
            user: "demo".to_string(),
            run_level: "HighestAvailable".to_string(),
            logon_type: "InteractiveToken".to_string(),
            command: "%ProgramData%\\tool.exe".to_string(),
            arguments: String::new(),
            triggers: vec!["Logon".to_string()],
            hidden: true,
        };
        assert_eq!(
            explain_task(&row),
            Some("runs from a user-writable directory")
        );
        let empty = TaskRow {
            command: String::new(),
            ..row.clone()
        };
        assert_eq!(explain_task(&empty), Some("no executable action recorded"));
        let idle = TaskRow {
            command: "C:\\Windows\\System32\\cmd.exe".to_string(),
            hidden: false,
            run_level: "LeastPrivilege".to_string(),
            ..row
        };
        assert_eq!(explain_task(&idle), None);
    }

    #[test]
    fn unescapes_xml_entities() {
        assert_eq!(xml_unescape("a &amp; b &lt;c&gt;"), "a & b <c>");
    }
}

#[cfg(test)]
mod update_tests {
    use super::*;

    #[test]
    fn extracts_kb_ids_from_package_names() {
        assert_eq!(
            extract_kb("Package_for_KB5055518~31bf3856ad364e35~amd64~~10.0.1.12").as_deref(),
            Some("KB5055518")
        );
        assert_eq!(
            extract_kb("package_for_kb5044284").as_deref(),
            Some("KB5044284")
        );
        assert_eq!(extract_kb("KB123"), None);
        assert_eq!(extract_kb("unrelated"), None);
    }
}
