//! Hardening advice for explicitly configured host controls.
//!
//! Every check is read-only. A warning means the stored setting disagrees with
//! the hardened value. Advice names the exact location and proposed value; LULZ?
//! never applies it, never launches the tool that would, and never claims a
//! setting is effective when the policy value is absent.

use async_trait::async_trait;
use serde_json::json;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::core::{Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};

static HARDENING_PARAMS: [ParamSpec; 1] = [ParamSpec {
    key: "max",
    label: "Rows",
    kind: ParamKind::Number,
    default: "40",
    help: "Maximum advisory rows shown (1-80).",
}];

static HARDENING_META: ModuleMeta = ModuleMeta {
    id: "system.hardening",
    name: "Hardening advisor",
    category: Category::System,
    summary: "Reads a fixed set of Windows security controls and prints the exact hardening change for each insecure or unconfigured value. Read-only: nothing is applied.",
    params: &HARDENING_PARAMS,
};

pub struct Hardening;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hive {
    Machine,
    User,
}

#[derive(Clone, Debug)]
struct Rule {
    control: &'static str,
    hive: Hive,
    path: &'static str,
    value: &'static str,
    hardened: &'static str,
    rationale: &'static str,
    kind: RuleKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleKind {
    DwordEquals(u32),
    DwordAtLeast(u32),
}

#[derive(Clone, Debug)]
struct Verdict {
    control: &'static str,
    state: &'static str,
    current: String,
    expected: String,
    rationale: &'static str,
    location: String,
}

const RULES: [Rule; 12] = [
    Rule {
        control: "UAC enabled",
        hive: Hive::Machine,
        path: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        value: "EnableLUA",
        hardened: "1",
        rationale: "User Account Control separates standard and elevated activity.",
        kind: RuleKind::DwordEquals(1),
    },
    Rule {
        control: "SMB signing required",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
        value: "RequireSecuritySignature",
        hardened: "1",
        rationale: "Signing blocks SMB relay with unsigned sessions.",
        kind: RuleKind::DwordEquals(1),
    },
    Rule {
        control: "SMBv1 disabled",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
        value: "SMB1",
        hardened: "0",
        rationale: "SMBv1 has no modern integrity protection and is obsolete.",
        kind: RuleKind::DwordEquals(0),
    },
    Rule {
        control: "WDigest credential caching disabled",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
        value: "UseLogonCredential",
        hardened: "0",
        rationale: "WDigest can retain reusable logon material in memory.",
        kind: RuleKind::DwordEquals(0),
    },
    Rule {
        control: "LSA protection enabled",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        value: "RunAsPPL",
        hardened: "1",
        rationale: "Protected LSA raises the bar for credential-oriented injection.",
        kind: RuleKind::DwordAtLeast(1),
    },
    Rule {
        control: "NTLM minimum session security",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0",
        value: "NtlmMinClientSec",
        hardened: "537395200",
        rationale: "Require NTLMv2 and 128-bit session security for outbound NTLM.",
        kind: RuleKind::DwordAtLeast(0x2008_0000),
    },
    Rule {
        control: "LM compatibility level",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        value: "LmCompatibilityLevel",
        hardened: "5",
        rationale: "Refuse LM and NTLMv1 responses; send NTLMv2 only.",
        kind: RuleKind::DwordAtLeast(5),
    },
    Rule {
        control: "AlwaysInstallElevated disabled",
        hive: Hive::Machine,
        path: "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        value: "AlwaysInstallElevated",
        hardened: "0",
        rationale: "This policy lets any user install a package with system rights.",
        kind: RuleKind::DwordEquals(0),
    },
    Rule {
        control: "AlwaysInstallElevated disabled (user policy)",
        hive: Hive::User,
        path: "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        value: "AlwaysInstallElevated",
        hardened: "0",
        rationale: "Both policy hives must be off; either one on is sufficient for abuse.",
        kind: RuleKind::DwordEquals(0),
    },
    Rule {
        control: "RDP Network Level Authentication",
        hive: Hive::Machine,
        path: "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
        value: "UserAuthentication",
        hardened: "1",
        rationale: "NLA authenticates the client before a session is created.",
        kind: RuleKind::DwordEquals(1),
    },
    Rule {
        control: "PowerShell script block logging",
        hive: Hive::Machine,
        path: "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
        value: "EnableScriptBlockLogging",
        hardened: "1",
        rationale: "Visibility only: records script blocks for later triage.",
        kind: RuleKind::DwordEquals(1),
    },
    Rule {
        control: "LLMNR disabled",
        hive: Hive::Machine,
        path: "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
        value: "EnableMulticast",
        hardened: "0",
        rationale: "LLMNR answers can be spoofed on a shared segment.",
        kind: RuleKind::DwordEquals(0),
    },
];

fn root(hive: Hive) -> RegKey {
    match hive {
        Hive::Machine => RegKey::predef(HKEY_LOCAL_MACHINE),
        Hive::User => RegKey::predef(HKEY_CURRENT_USER),
    }
}

fn evaluate(rule: &Rule, current: Option<u32>) -> Verdict {
    let location = format!(
        "{}\\{} = {}",
        match rule.hive {
            Hive::Machine => "HKLM",
            Hive::User => "HKCU",
        },
        rule.path,
        rule.value
    );
    match current {
        None => Verdict {
            control: rule.control,
            state: "not configured",
            current: "(absent)".to_string(),
            expected: rule.hardened.to_string(),
            rationale: rule.rationale,
            location,
        },
        Some(observed) if matches!(rule.kind, RuleKind::DwordEquals(value) if observed == value) => {
            Verdict {
                control: rule.control,
                state: "hardened",
                current: observed.to_string(),
                expected: rule.hardened.to_string(),
                rationale: rule.rationale,
                location,
            }
        }
        Some(observed) if matches!(rule.kind, RuleKind::DwordAtLeast(min) if observed >= min) => {
            Verdict {
                control: rule.control,
                state: "hardened",
                current: observed.to_string(),
                expected: format!(">= {}", rule.hardened),
                rationale: rule.rationale,
                location,
            }
        }
        Some(observed) => Verdict {
            control: rule.control,
            state: "insecure",
            current: observed.to_string(),
            expected: rule.hardened.to_string(),
            rationale: rule.rationale,
            location,
        },
    }
}

fn inspect() -> Vec<Verdict> {
    let mut rows = Vec::new();
    for rule in RULES.iter() {
        let observed = root(rule.hive)
            .open_subkey_with_flags(rule.path, KEY_READ)
            .ok()
            .and_then(|key| key.get_value::<u32, _>(rule.value).ok());
        rows.push(evaluate(rule, observed));
    }
    rows
}

#[async_trait]
impl Module for Hardening {
    fn meta(&self) -> &'static ModuleMeta {
        &HARDENING_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let limit = params.u64_or("max", 40).clamp(1, 80) as usize;
        let rows = inspect();
        let insecure = rows.iter().filter(|row| row.state == "insecure").count();
        let absent = rows
            .iter()
            .filter(|row| row.state == "not configured")
            .count();
        let hardened = rows.iter().filter(|row| row.state == "hardened").count();
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "controls",
            format!(
                "{} checked · {insecure} insecure · {absent} not configured · {hardened} hardened",
                rows.len()
            ),
        ));
        for row in rows.iter().take(limit) {
            ctx.check()?;
            let text = format!(
                "{} · observed {} · expected {} · advice: set {}; not applied",
                row.rationale, row.current, row.expected, row.location
            );
            match row.state {
                "insecure" => out.push(Finding::warn(row.control.to_string(), text)),
                "not configured" => {
                    out.push(Finding::info(format!("{} (unset)", row.control), text))
                }
                _ => out.push(Finding::ok(row.control.to_string(), text)),
            }
        }
        if insecure == 0 {
            out.push(Finding::ok(
                "insecure settings",
                "no explicitly insecure value was found in this fixed set",
            ));
        }
        out.note("advisory only: every proposed change requires an administrator, a maintenance window and explicit approval outside LULZ?");
        let data: Vec<serde_json::Value> = rows
            .iter()
            .map(|row| {
                json!({
                    "control": row.control,
                    "state": row.state,
                    "observed": row.current,
                    "expected": row.expected,
                    "rationale": row.rationale,
                    "location": row.location,
                })
            })
            .collect();
        Ok(out.with_data(json!({
            "control_count": rows.len(),
            "insecure": insecure,
            "not_configured": absent,
            "hardened": hardened,
            "controls": data,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Rule {
        Rule {
            control: "UAC enabled",
            hive: Hive::Machine,
            path: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            value: "EnableLUA",
            hardened: "1",
            rationale: "test",
            kind: RuleKind::DwordEquals(1),
        }
    }

    #[test]
    fn classifies_equals_rules() {
        assert_eq!(evaluate(&sample(), Some(1)).state, "hardened");
        assert_eq!(evaluate(&sample(), Some(0)).state, "insecure");
        assert_eq!(evaluate(&sample(), None).state, "not configured");
    }

    #[test]
    fn classifies_minimum_rules() {
        let rule = Rule {
            kind: RuleKind::DwordAtLeast(5),
            hardened: "5",
            ..sample()
        };
        assert_eq!(evaluate(&rule, Some(5)).expected, ">= 5");
        assert_eq!(evaluate(&rule, Some(4)).state, "insecure");
        assert_eq!(evaluate(&rule, Some(9)).state, "hardened");
    }
}
