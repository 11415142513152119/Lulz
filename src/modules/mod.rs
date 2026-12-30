//! Module framework: metadata, parameters, findings and the native module registry.

use async_trait::async_trait;

use crate::core::{Params, Result};
use crate::engine::ModuleContext;

#[cfg(windows)]
pub mod accounts;
pub mod analysis;
pub mod banners;
pub mod crypto;
#[cfg(windows)]
pub mod devices;
pub mod discovery;
pub mod forensics;
#[cfg(windows)]
pub mod hardening;
pub mod hostops;
pub mod ioc;
#[cfg(windows)]
pub mod listeners;
pub mod monitoring;
#[cfg(windows)]
pub mod netconfig;
pub mod network;
pub mod recon;
pub mod reporting;
#[cfg(windows)]
pub mod signature;
pub mod surface;
pub mod system;
pub mod tokens;
pub mod web;
#[cfg(windows)]
pub mod winaudit;
pub mod wireshark;

/// Categories used by the module explorer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    System,
    Network,
    WebSecurity,
    Analysis,
    Cryptography,
    Monitoring,
    Reporting,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::System,
        Category::Network,
        Category::WebSecurity,
        Category::Analysis,
        Category::Cryptography,
        Category::Monitoring,
        Category::Reporting,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::System => "HOST",
            Category::Network => "NETWORK",
            Category::WebSecurity => "WEB",
            Category::Analysis => "FORENSICS",
            Category::Cryptography => "CRYPTO",
            Category::Monitoring => "TELEMETRY",
            Category::Reporting => "REPORTS",
        }
    }
}

/// Finding severity, ordered from informational to actionable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Ok,
    Warn,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Ok => "PASS",
            Severity::Warn => "WARN",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub label: String,
    pub value: String,
    pub severity: Severity,
}

impl Finding {
    pub fn new(severity: Severity, label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            severity,
        }
    }

    pub fn info(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(Severity::Info, label, value)
    }

    pub fn ok(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(Severity::Ok, label, value)
    }

    pub fn warn(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(Severity::Warn, label, value)
    }

    pub fn high(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(Severity::High, label, value)
    }
}

/// Result of one module run.
#[derive(Clone, Debug)]
pub struct ModuleOutput {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub data: serde_json::Value,
}

impl Default for ModuleOutput {
    fn default() -> Self {
        Self {
            findings: Vec::new(),
            notes: Vec::new(),
            data: serde_json::json!({}),
        }
    }
}

impl ModuleOutput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = data;
        self
    }
}

/// Form field shown in the module explorer.
#[derive(Clone, Copy, Debug)]
pub enum ParamKind {
    Text,
    Number,
    Bool,
    Choice(&'static [&'static str]),
    Multiline,
}

#[derive(Clone, Copy, Debug)]
pub struct ParamSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: ParamKind,
    pub default: &'static str,
    pub help: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub struct ModuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub category: Category,
    pub summary: &'static str,
    pub params: &'static [ParamSpec],
}

/// A native capability. Modules are independent: one failing never stops another.
#[async_trait]
pub trait Module: Send + Sync {
    fn meta(&self) -> &'static ModuleMeta;

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput>;
}

/// All modules shipped with this build, in explorer order.
pub fn registry() -> Vec<std::sync::Arc<dyn Module>> {
    use std::sync::Arc;
    vec![
        Arc::new(system::SystemInfo),
        Arc::new(system::ProcessList),
        Arc::new(system::SystemAudit),
        Arc::new(network::Interfaces),
        Arc::new(network::Connectivity),
        Arc::new(network::DnsLookup),
        Arc::new(network::PortScan),
        Arc::new(web::HeaderAudit),
        Arc::new(web::TlsInspect),
        Arc::new(discovery::SameOriginLinks),
        Arc::new(discovery::BoundedDiscovery),
        Arc::new(analysis::FileAnalysis),
        Arc::new(analysis::LogAnalysis),
        Arc::new(crypto::CryptoToolkit),
        Arc::new(monitoring::MonitorSample),
        Arc::new(reporting::Export),
        Arc::new(recon::IpIntel),
        Arc::new(recon::EmailIntel),
        Arc::new(recon::PhoneIntel),
        Arc::new(surface::TechFingerprint),
        Arc::new(surface::SiteAudit),
        Arc::new(forensics::ExifReader),
        Arc::new(forensics::Identifiers),
        Arc::new(forensics::SecretScan),
        Arc::new(tokens::JwtInspector),
        Arc::new(tokens::TotpCheck),
        Arc::new(ioc::IocScan),
        #[cfg(windows)]
        Arc::new(winaudit::Services),
        #[cfg(windows)]
        Arc::new(winaudit::Posture),
        #[cfg(windows)]
        Arc::new(signature::Authenticode),
        #[cfg(windows)]
        Arc::new(netconfig::NetConfig),
        #[cfg(windows)]
        Arc::new(winaudit::EventTriage),
        #[cfg(windows)]
        Arc::new(winaudit::RouteTrace),
        #[cfg(windows)]
        Arc::new(accounts::Accounts),
        #[cfg(windows)]
        Arc::new(accounts::LockoutPolicy),
        #[cfg(windows)]
        Arc::new(winaudit::ScheduledTasks),
        #[cfg(windows)]
        Arc::new(hardening::Hardening),
        Arc::new(banners::Banners),
        Arc::new(hostops::HostDiscovery),
        Arc::new(hostops::MultiTargetSweep),
        Arc::new(web::VulnerabilityIndicators),
        Arc::new(web::CompositeSiteReport),
        #[cfg(windows)]
        Arc::new(devices::UsbHistory),
        #[cfg(windows)]
        Arc::new(listeners::Listeners),
        Arc::new(wireshark::PacketCapture),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_unique_and_complete() {
        let modules = registry();
        assert!(modules.len() >= 12);
        let mut ids: Vec<&str> = modules.iter().map(|m| m.meta().id).collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count, "module ids must be unique");
        for module in &modules {
            let meta = module.meta();
            assert!(meta.id.contains('.'), "ids are namespaced: {}", meta.id);
            assert!(!meta.summary.is_empty());
            assert!(!meta.name.is_empty());
        }
    }
}
