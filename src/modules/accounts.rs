//! Local account and group-membership audit.
//!
//! Accounts are enumerated read-only through `netapi32`; group names are resolved
//! to SIDs with `advapi32` so privileged built-in groups are detected by identity,
//! not by localized display name. No password material is read, and nothing is
//! changed.

use std::collections::BTreeMap;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::slice;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};

const NERR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;
const FILTER_NORMAL_ACCOUNT: u32 = 0x0002;
const MAX_PREFERRED_LENGTH: u32 = 0xFFFF_FFFF;
const LG_INCLUDE_INDIRECT: u32 = 0x0001;

const UF_ACCOUNTDISABLE: u32 = 0x0000_0002;
const UF_LOCKOUT: u32 = 0x0000_0010;
const UF_PASSWD_NOTREQD: u32 = 0x0000_0020;
const UF_DONT_EXPIRE_PASSWD: u32 = 0x0001_0000;

const ADMIN_SID: &str = "S-1-5-32-544";
const GUEST_SID: &str = "S-1-5-32-546";
const RDP_SID: &str = "S-1-5-32-555";
const BACKUP_SID: &str = "S-1-5-32-551";
const DCOM_SID: &str = "S-1-5-32-562";
const REMOTE_MGMT_SID: &str = "S-1-5-32-580";

type NetStatus = u32;

#[repr(C)]
struct UserInfo1 {
    name: *mut u16,
    password: *mut u16,
    password_age: u32,
    privilege: u32,
    home_dir: *mut u16,
    comment: *mut u16,
    flags: u32,
    script_path: *mut u16,
}

#[repr(C)]
struct LocalGroupUsersInfo0 {
    name: *mut u16,
}

#[link(name = "netapi32")]
extern "system" {
    fn NetUserEnum(
        server: *const u16,
        level: u32,
        filter: u32,
        buffer: *mut *mut u8,
        preferred_max_length: u32,
        entries_read: *mut u32,
        total_entries: *mut u32,
        resume_handle: *mut u32,
    ) -> NetStatus;
    fn NetUserGetLocalGroups(
        server: *const u16,
        user: *const u16,
        level: u32,
        flags: u32,
        buffer: *mut *mut u8,
        preferred_max_length: u32,
        entries_read: *mut u32,
        total_entries: *mut u32,
    ) -> NetStatus;
    fn NetApiBufferFree(buffer: *mut c_void) -> NetStatus;
    fn NetUserModalsGet(server: *const u16, level: u32, buffer: *mut *mut u8) -> NetStatus;
}

#[link(name = "advapi32")]
extern "system" {
    fn LookupAccountNameW(
        system: *const u16,
        account: *const u16,
        sid: *mut c_void,
        sid_length: *mut u32,
        domain: *mut u16,
        domain_length: *mut u32,
        sid_use: *mut i32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Reads a NUL-terminated UTF-16 string owned by a NetAPI buffer.
unsafe fn read_wide(value: *const u16) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    while *value.add(length) != 0 {
        length += 1;
        if length > 32_768 {
            break;
        }
    }
    String::from_utf16_lossy(slice::from_raw_parts(value, length))
}

fn lookup_sid(account: &str) -> Option<String> {
    let name = wide(account);
    let mut sid = [0u8; 68];
    let mut sid_length = sid.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_length = domain.len() as u32;
    let mut sid_use = 0i32;
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut text: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid.as_mut_ptr() as *mut c_void, &mut text) };
    if ok == 0 || text.is_null() {
        return None;
    }
    let rendered = unsafe { read_wide(text) };
    unsafe {
        LocalFree(text as *mut c_void);
    }
    Some(rendered)
}

fn group_label(sid: &str) -> Option<&'static str> {
    match sid {
        ADMIN_SID => Some("administrators"),
        GUEST_SID => Some("guests"),
        RDP_SID => Some("remote desktop"),
        BACKUP_SID => Some("backup operators"),
        DCOM_SID => Some("distributed COM"),
        REMOTE_MGMT_SID => Some("remote management"),
        _ => None,
    }
}

fn user_groups(name: &str) -> Vec<String> {
    let account = wide(name);
    let mut buffer: *mut u8 = ptr::null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let status = unsafe {
        NetUserGetLocalGroups(
            ptr::null(),
            account.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
        )
    };
    if status != NERR_SUCCESS || buffer.is_null() {
        return Vec::new();
    }
    let mut groups = Vec::with_capacity(read as usize);
    unsafe {
        let entries = slice::from_raw_parts(buffer as *const LocalGroupUsersInfo0, read as usize);
        for entry in entries {
            let name = read_wide(entry.name);
            if !name.is_empty() {
                groups.push(name);
            }
        }
        NetApiBufferFree(buffer as *mut c_void);
    }
    groups.sort_by_key(|name| name.to_ascii_lowercase());
    groups
}

#[derive(Clone, Debug)]
struct Account {
    name: String,
    comment: String,
    privilege: u32,
    flags: u32,
    password_age: u32,
    sid: Option<String>,
    groups: Vec<String>,
    group_labels: Vec<&'static str>,
}

impl Account {
    fn enabled(&self) -> bool {
        self.flags & UF_ACCOUNTDISABLE == 0
    }

    fn locked(&self) -> bool {
        self.flags & UF_LOCKOUT != 0
    }

    fn password_required(&self) -> bool {
        self.flags & UF_PASSWD_NOTREQD == 0
    }

    fn password_expires(&self) -> bool {
        self.flags & UF_DONT_EXPIRE_PASSWD == 0
    }

    fn is_admin(&self) -> bool {
        self.privilege == 2
            || self.group_labels.contains(&"administrators")
            || self.sid.as_deref().and_then(rid) == Some(500)
    }
}

fn rid(sid: &str) -> Option<u32> {
    sid.rsplit('-').next()?.parse::<u32>().ok()
}

fn password_age_label(seconds: u32) -> String {
    if seconds == u32::MAX {
        return "unknown".to_string();
    }
    let days = seconds / 86_400;
    if days >= 365 {
        format!("{:.1} year(s)", days as f64 / 365.0)
    } else if days >= 1 {
        format!("{days} day(s)")
    } else {
        format!("{seconds} second(s)")
    }
}

fn collect_accounts() -> std::result::Result<Vec<Account>, String> {
    let mut accounts = Vec::new();
    let mut resume = 0u32;
    loop {
        let mut buffer: *mut u8 = ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let status = unsafe {
            NetUserEnum(
                ptr::null(),
                1,
                FILTER_NORMAL_ACCOUNT,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if status != NERR_SUCCESS && status != ERROR_MORE_DATA {
            return Err(format!("NetUserEnum returned status {status}"));
        }
        if buffer.is_null() || read == 0 {
            break;
        }
        unsafe {
            let entries = slice::from_raw_parts(buffer as *const UserInfo1, read as usize);
            for info in entries {
                let name = read_wide(info.name);
                if name.is_empty() {
                    continue;
                }
                let sid = lookup_sid(&name);
                accounts.push(Account {
                    name,
                    comment: read_wide(info.comment),
                    privilege: info.privilege,
                    flags: info.flags,
                    password_age: info.password_age,
                    sid,
                    groups: Vec::new(),
                    group_labels: Vec::new(),
                });
            }
            NetApiBufferFree(buffer as *mut c_void);
        }
        if status != ERROR_MORE_DATA || accounts.len() >= 1_000 {
            break;
        }
    }

    let mut labels: BTreeMap<String, Option<&'static str>> = BTreeMap::new();
    for account in accounts.iter_mut() {
        account.groups = user_groups(&account.name);
        for group in &account.groups {
            let label = *labels
                .entry(group.clone())
                .or_insert_with(|| lookup_sid(group).as_deref().and_then(group_label));
            if let Some(label) = label {
                account.group_labels.push(label);
            }
        }
        account.group_labels.sort_unstable();
        account.group_labels.dedup();
    }
    accounts.sort_by_key(|account| account.name.to_ascii_lowercase());
    Ok(accounts)
}

static ACCOUNTS_PARAMS: [ParamSpec; 1] = [ParamSpec {
    key: "max",
    label: "Flagged accounts",
    kind: ParamKind::Number,
    default: "12",
    help: "Maximum flagged accounts shown (1-40). Full data is retained in JSON.",
}];

static ACCOUNTS_META: ModuleMeta = ModuleMeta {
    id: "system.accounts",
    name: "Local accounts",
    category: Category::System,
    summary: "Audits local users, group membership and risky account flags without reading password material.",
    params: &ACCOUNTS_PARAMS,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct UserModalsInfo0 {
    min_password_length: u32,
    max_password_age: u32,
    min_password_age: u32,
    force_logoff: u32,
    password_history: u32,
    password_properties: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserModalsInfo3 {
    lockout_duration: u32,
    observation_window: u32,
    lockout_threshold: u32,
}

fn modals0() -> Option<UserModalsInfo0> {
    let mut buffer: *mut u8 = ptr::null_mut();
    let status = unsafe { NetUserModalsGet(ptr::null(), 0, &mut buffer) };
    if status != NERR_SUCCESS || buffer.is_null() {
        return None;
    }
    let value = unsafe { ptr::read(buffer as *const UserModalsInfo0) };
    unsafe {
        NetApiBufferFree(buffer as *mut c_void);
    }
    Some(value)
}

fn modals3() -> Option<UserModalsInfo3> {
    let mut buffer: *mut u8 = ptr::null_mut();
    let status = unsafe { NetUserModalsGet(ptr::null(), 3, &mut buffer) };
    if status != NERR_SUCCESS || buffer.is_null() {
        return None;
    }
    let value = unsafe { ptr::read(buffer as *const UserModalsInfo3) };
    unsafe {
        NetApiBufferFree(buffer as *mut c_void);
    }
    Some(value)
}

fn duration_label(minutes: u32) -> String {
    if minutes == 0 {
        "until an administrator unlocks".to_string()
    } else if minutes < 60 {
        format!("{minutes} minute(s)")
    } else if minutes < 60 * 24 {
        format!("{} minute(s) ({}h)", minutes, minutes / 60)
    } else {
        format!("{} day(s)", minutes / (60 * 24))
    }
}

fn age_label(seconds: u32) -> String {
    if seconds == 0 {
        "never".to_string()
    } else if seconds < 86_400 {
        format!("{} hour(s)", seconds / 3_600)
    } else {
        format!("{} day(s)", seconds / 86_400)
    }
}

static POLICY_PARAMS: [ParamSpec; 0] = [];

static POLICY_META: ModuleMeta = ModuleMeta {
    id: "system.lockout",
    name: "Lockout and password policy",
    category: Category::System,
    summary: "Reads the local or domain account-lockout threshold and password policy, and explains weak settings without changing them.",
    params: &POLICY_PARAMS,
};

pub struct LockoutPolicy;

#[async_trait]
impl Module for LockoutPolicy {
    fn meta(&self) -> &'static ModuleMeta {
        &POLICY_META
    }

    async fn run(&self, ctx: &ModuleContext, _params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let mut out = ModuleOutput::new();
        let lockout = modals3();
        let policy = modals0();
        let mut weak = 0usize;

        match lockout {
            Some(info) => {
                if info.lockout_threshold == 0 {
                    weak += 1;
                    out.push(Finding::warn(
                        "account lockout",
                        "threshold is 0; password guessing is not rate-limited by lockout",
                    ));
                } else {
                    out.push(Finding::ok(
                        "account lockout",
                        format!(
                            "{} attempt(s) · duration {} · observation window {}",
                            info.lockout_threshold,
                            duration_label(info.lockout_duration),
                            duration_label(info.observation_window)
                        ),
                    ));
                    if info.lockout_threshold > 10 {
                        weak += 1;
                        out.push(Finding::warn(
                            "lockout threshold",
                            format!(
                                "{} attempts is unusually permissive",
                                info.lockout_threshold
                            ),
                        ));
                    }
                    if info.lockout_duration > 0 && info.lockout_duration < 15 {
                        weak += 1;
                        out.push(Finding::warn(
                            "lockout duration",
                            format!(
                                "{} is too short to slow guessing",
                                duration_label(info.lockout_duration)
                            ),
                        ));
                    }
                }
            }
            None => out.push(Finding::warn(
                "account lockout",
                "the lockout policy could not be read (access denied or unsupported)",
            )),
        }

        match policy {
            Some(info) => {
                out.push(Finding::info(
                    "password length",
                    format!("minimum {} character(s)", info.min_password_length),
                ));
                out.push(Finding::info(
                    "password history",
                    format!("{} remembered password(s)", info.password_history),
                ));
                out.push(Finding::info(
                    "password maximum age",
                    age_label(info.max_password_age),
                ));
                if info.min_password_length < 8 {
                    weak += 1;
                    out.push(Finding::warn(
                        "password length",
                        "minimum is below 8 characters",
                    ));
                }
                if info.password_history < 5 {
                    weak += 1;
                    out.push(Finding::warn(
                        "password history",
                        "fewer than 5 remembered passwords allows immediate reuse",
                    ));
                }
                if info.password_properties & 1 == 0 {
                    weak += 1;
                    out.push(Finding::warn(
                        "password complexity",
                        "complexity requirements are disabled",
                    ));
                }
                if info.max_password_age != 0 && info.max_password_age > 365 * 86_400 {
                    weak += 1;
                    out.push(Finding::warn(
                        "password maximum age",
                        "passwords can remain valid for more than a year",
                    ));
                }
            }
            None => out.push(Finding::warn(
                "password policy",
                "the password policy could not be read (access denied or unsupported)",
            )),
        }

        out.push(if weak == 0 {
            Finding::ok("policy", "no weak lockout or password setting was observed")
        } else {
            Finding::info("policy", format!("{weak} setting(s) worth review"))
        });
        out.note("read-only audit via NetUserModalsGet; nothing is changed and no password material is read");

        Ok(out.with_data(json!({
            "lockout_threshold": lockout.as_ref().map(|info| info.lockout_threshold),
            "lockout_duration_minutes": lockout.as_ref().map(|info| info.lockout_duration),
            "observation_window_minutes": lockout.as_ref().map(|info| info.observation_window),
            "password_min_length": policy.as_ref().map(|info| info.min_password_length),
            "password_history": policy.as_ref().map(|info| info.password_history),
            "password_max_age_seconds": policy.as_ref().map(|info| info.max_password_age),
            "password_complexity": policy.as_ref().map(|info| info.password_properties & 1 == 1),
            "weak_settings": weak,
        })))
    }
}

pub struct Accounts;

#[async_trait]
impl Module for Accounts {
    fn meta(&self) -> &'static ModuleMeta {
        &ACCOUNTS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let limit = params.u64_or("max", 12).clamp(1, 40) as usize;
        let accounts = collect_accounts().map_err(|message| Error::bad("accounts", message))?;
        let enabled = accounts.iter().filter(|account| account.enabled()).count();
        let admins: Vec<&Account> = accounts
            .iter()
            .filter(|account| account.enabled() && account.is_admin())
            .collect();

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "accounts",
            format!(
                "{} local account(s) · {enabled} enabled · {} enabled administrator(s)",
                accounts.len(),
                admins.len()
            ),
        ));
        if !admins.is_empty() {
            out.push(Finding::info(
                "administrators",
                admins
                    .iter()
                    .map(|account| account.name.as_str())
                    .take(limit)
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }

        let mut flags = 0usize;
        for account in accounts.iter() {
            if !account.enabled() {
                continue;
            }
            if !account.password_required() {
                flags += 1;
                if flags <= limit {
                    out.push(Finding::high(
                        format!("account {}", account.name),
                        "password is not required (UF_PASSWD_NOTREQD)",
                    ));
                }
            }
            if account.sid.as_deref().and_then(rid) == Some(500) {
                flags += 1;
                if flags <= limit {
                    out.push(Finding::warn(
                        "built-in administrator",
                        "the built-in Administrator account is enabled",
                    ));
                }
            }
            if account.sid.as_deref().and_then(rid) == Some(501) {
                flags += 1;
                if flags <= limit {
                    out.push(Finding::high(
                        format!("account {}", account.name),
                        "the Guest account is enabled",
                    ));
                }
            }
            if account.is_admin() && !account.password_expires() {
                flags += 1;
                if flags <= limit {
                    out.push(Finding::warn(
                        format!("administrator {}", account.name),
                        "password never expires (UF_DONT_EXPIRE_PASSWD)",
                    ));
                }
            }
            let age = account.password_age;
            if account.password_expires() && age != u32::MAX && age / 86_400 > 365 {
                flags += 1;
                if flags <= limit {
                    out.push(Finding::warn(
                        format!("account {}", account.name),
                        format!("password age is {}", password_age_label(age)),
                    ));
                }
            }
        }
        if flags == 0 {
            out.push(Finding::ok(
                "account flags",
                "no enabled account has a missing-password flag or a stale admin password",
            ));
        }
        if !accounts
            .iter()
            .any(|account| account.group_labels.contains(&"remote desktop"))
        {
            out.push(Finding::ok(
                "remote desktop",
                "no local account is a member of Remote Desktop Users",
            ));
        }

        ctx.check()?;
        let rows: Vec<serde_json::Value> = accounts
            .iter()
            .map(|account| {
                let groups: Vec<serde_json::Value> = account
                    .groups
                    .iter()
                    .map(|group| {
                        json!({
                            "name": group,
                            "label": lookup_sid(group).as_deref().and_then(group_label),
                        })
                    })
                    .collect();
                json!({
                    "name": account.name,
                    "sid": account.sid,
                    "comment": account.comment,
                    "enabled": account.enabled(),
                    "locked_out": account.locked(),
                    "password_required": account.password_required(),
                    "password_expires": account.password_expires(),
                    "password_age": password_age_label(account.password_age),
                    "privilege": match account.privilege {
                        0 => "guest",
                        1 => "user",
                        2 => "administrator",
                        _ => "unknown",
                    },
                    "groups": groups,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "user_count": accounts.len(),
            "enabled": enabled,
            "administrators": admins.iter().map(|account| account.name.clone()).collect::<Vec<_>>(),
            "users": rows,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_labels_are_human_readable() {
        assert_eq!(duration_label(0), "until an administrator unlocks");
        assert_eq!(duration_label(30), "30 minute(s)");
        assert_eq!(duration_label(120), "120 minute(s) (2h)");
        assert_eq!(duration_label(2 * 24 * 60), "2 day(s)");
        assert_eq!(age_label(0), "never");
        assert_eq!(age_label(42 * 86_400), "42 day(s)");
    }

    #[test]
    fn policy_structs_are_the_documented_layout() {
        assert_eq!(std::mem::size_of::<UserModalsInfo0>(), 24);
        assert_eq!(std::mem::size_of::<UserModalsInfo3>(), 12);
    }

    #[test]
    fn privileged_group_sids_are_identified() {
        assert_eq!(group_label(ADMIN_SID), Some("administrators"));
        assert_eq!(group_label(RDP_SID), Some("remote desktop"));
        assert_eq!(group_label("S-1-5-32-545"), None);
    }

    #[test]
    fn rid_is_taken_from_the_last_sid_component() {
        assert_eq!(rid("S-1-5-21-1-2-3-500"), Some(500));
        assert_eq!(rid("not-a-sid"), None);
    }

    #[test]
    fn account_flags_and_password_age_are_readable() {
        let account = Account {
            name: "audit".to_string(),
            comment: String::new(),
            privilege: 1,
            flags: UF_PASSWD_NOTREQD | UF_DONT_EXPIRE_PASSWD,
            password_age: 400 * 86_400,
            sid: None,
            groups: Vec::new(),
            group_labels: Vec::new(),
        };
        assert!(account.enabled());
        assert!(!account.password_required());
        assert!(!account.password_expires());
        assert_eq!(password_age_label(u32::MAX), "unknown");
        assert_eq!(password_age_label(86_400), "1 day(s)");
        assert!(password_age_label(400 * 86_400).contains("1.1 year"));
    }
}
