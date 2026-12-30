//! Central authorization scope for every outbound network operation.
//!
//! There is exactly one place in the application that decides whether a target
//! may be contacted: ScopeService::authorize. Modules never inspect the
//! configured list themselves and never open a socket before calling it.
//!
//! A decision has three inputs:
//!
//! 1. the configured rules (exact host, "*.suffix", IPv4/IPv6 CIDR),
//! 2. the loopback policy,
//! 3. the addresses the host actually resolves to.
//!
//! Hostname resolutions are pinned for the lifetime of the service. If a later
//! lookup returns a different address set the request is denied instead of
//! silently following the new answer, which removes the DNS-rebinding window
//! between "authorized" and "connected".
//!
//! Every decision is appended to a bounded in-memory ring and mirrored to the
//! log bus with the source "scope", so the reasoning behind a connection can be
//! audited after the fact.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use crate::core::logbus::{Level, LogBus};
use crate::core::{Error, Result};

/// Convenience CIDR sets for common lab networks. Selecting one only
/// appends explicit rules; it never bypasses ScopeService or expands the
/// scope implicitly.
pub const LAB_PRESETS: &[(&str, &[&str], bool)] = &[
    ("HTB VPN", &["10.129.0.0/16"], false),
    ("TryHackMe VPN", &["10.10.0.0/16", "10.11.0.0/16"], false),
    ("VirtualBox host-only", &["192.168.56.0/24"], false),
    ("VirtualBox NAT", &["10.0.2.0/24"], false),
    ("Local loopback", &["127.0.0.1/32", "::1/128"], true),
];

/// One parsed scope entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rule {
    /// A single host name (or IP literal) exactly as written.
    Exact(String),
    /// "*.example.com"; matches the suffix itself and any subdomain.
    Wildcard(String),
    /// Network and prefix length. Host bits are ignored.
    Cidr { network: IpAddr, prefix: u8 },
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rule::Exact(host) => write!(f, "{host}"),
            Rule::Wildcard(suffix) => write!(f, "*.{suffix}"),
            Rule::Cidr { network, prefix } => write!(f, "{network}/{prefix}"),
        }
    }
}

impl Rule {
    /// Parses one configured line. None means the line is not a usable rule.
    pub fn parse(raw: &str) -> Option<Rule> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        if let Some((network, prefix)) = raw.split_once('/') {
            let network: IpAddr = normalize_host(network).parse().ok()?;
            let prefix: u8 = prefix.trim().parse().ok()?;
            let max = if network.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return None;
            }
            return Some(Rule::Cidr { network, prefix });
        }
        let host = normalize_host(raw);
        if host.is_empty() {
            return None;
        }
        if let Some(suffix) = host.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return None;
            }
            return Some(Rule::Wildcard(suffix.to_string()));
        }
        if host.contains('*') {
            return None;
        }
        Some(Rule::Exact(host))
    }

    /// True when this rule authorizes host as written (no DNS involved).
    pub fn matches_host(&self, host: &str) -> bool {
        match self {
            Rule::Exact(entry) => entry == host,
            Rule::Wildcard(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
            Rule::Cidr { network, prefix } => host
                .parse::<IpAddr>()
                .map(|address| cidr_contains(*network, *prefix, address))
                .unwrap_or(false),
        }
    }

    /// True when this CIDR rule contains address.
    pub fn contains_address(&self, address: IpAddr) -> bool {
        match self {
            Rule::Cidr { network, prefix } => cidr_contains(*network, *prefix, address),
            _ => false,
        }
    }
}

/// Why a target was accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowReason {
    Loopback,
    ExactRule(String),
    WildcardRule(String),
    CidrRule(String),
    ResolvedIntoRules(Vec<String>),
}

impl fmt::Display for AllowReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AllowReason::Loopback => write!(f, "loopback permitted by settings"),
            AllowReason::ExactRule(rule) => write!(f, "exact rule {rule}"),
            AllowReason::WildcardRule(rule) => write!(f, "wildcard rule {rule}"),
            AllowReason::CidrRule(rule) => write!(f, "CIDR rule {rule}"),
            AllowReason::ResolvedIntoRules(rules) => {
                write!(f, "resolved address inside {}", rules.join(", "))
            }
        }
    }
}

/// The result of an authorization call.
#[derive(Clone, Debug)]
pub struct Authorization {
    /// Bare host (no scheme, path, credentials or port).
    pub host: String,
    /// Addresses the host resolved to; empty for a query-only name check.
    pub addresses: Vec<IpAddr>,
    /// Human-readable rule that allowed it.
    pub rule: String,
    /// True when the host name was resolved for this check.
    pub resolved: bool,
}

impl Authorization {
    /// Socket addresses to connect to, in resolution order.
    pub fn socket_addrs(&self, port: u16) -> Vec<std::net::SocketAddr> {
        self.addresses
            .iter()
            .map(|address| std::net::SocketAddr::new(*address, port))
            .collect()
    }
}

/// A recorded allow/deny decision, kept for audit.
#[derive(Clone, Debug)]
pub struct Decision {
    pub at: SystemTime,
    pub target: String,
    pub allowed: bool,
    pub reason: String,
    pub addresses: Vec<IpAddr>,
}

const DECISION_RING: usize = 256;

type Resolver = Box<dyn Fn(&str) -> Result<Vec<IpAddr>> + Send + Sync>;

/// The single authorization service shared by the engine and its modules.
pub struct ScopeService {
    rules: Vec<Rule>,
    allow_loopback: bool,
    log: Arc<LogBus>,
    resolver: Resolver,
    pins: Mutex<BTreeMap<String, Vec<IpAddr>>>,
    decisions: Mutex<Vec<Decision>>,
}

impl ScopeService {
    pub fn new(entries: &[String], allow_loopback: bool, log: Arc<LogBus>) -> Self {
        let rules = entries
            .iter()
            .filter_map(|entry| Rule::parse(entry))
            .collect();
        Self::with_resolver(rules, allow_loopback, log, Box::new(system_resolver))
    }

    /// Builds a service with an explicit resolver. Used by tests to simulate
    /// rebinding without touching the network.
    pub fn with_resolver(
        rules: Vec<Rule>,
        allow_loopback: bool,
        log: Arc<LogBus>,
        resolver: Resolver,
    ) -> Self {
        Self {
            rules,
            allow_loopback,
            log,
            resolver,
            pins: Mutex::new(BTreeMap::new()),
            decisions: Mutex::new(Vec::new()),
        }
    }

    /// Rebuilds the rules from a configuration that may have changed. Pins are
    /// deliberately preserved: changing the scope must not reset a hostname to
    /// a new address set without a fresh decision.
    pub fn reconfigure(&mut self, entries: &[String], allow_loopback: bool) {
        self.rules = entries
            .iter()
            .filter_map(|entry| Rule::parse(entry))
            .collect();
        self.allow_loopback = allow_loopback;
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Configured lines that do not parse as a rule. Surfaced in Settings so a
    /// typo can never silently widen or narrow the scope.
    pub fn invalid_rules(&self, entries: &[String]) -> Vec<String> {
        entries
            .iter()
            .filter(|entry| !entry.trim().is_empty() && Rule::parse(entry).is_none())
            .cloned()
            .collect()
    }

    /// Authorizes a target written as a host, host:port or full URL.
    ///
    /// Returns an error (never a silent false) so the caller can surface the
    /// exact reason to the operator and to the operation log.
    pub fn authorize(&self, target: &str) -> Result<Authorization> {
        let host = normalize_host(target);
        if host.is_empty() {
            self.reject(target, "target host is empty", Vec::new());
            return Err(Error::bad("target", "target host is empty"));
        }

        // Literal addresses bypass DNS entirely.
        if let Ok(address) = host.parse::<IpAddr>() {
            return self.authorize_address(&host, address);
        }

        if is_loopback_name(&host) {
            return if self.allow_loopback {
                let mut addresses = self.resolve(&host).unwrap_or_default();
                addresses.retain(|address| address.is_loopback());
                if addresses.is_empty() {
                    addresses.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
                }
                let auth = Authorization {
                    host: host.clone(),
                    addresses,
                    rule: "loopback".to_string(),
                    resolved: false,
                };
                self.accept(&auth, AllowReason::Loopback);
                Ok(auth)
            } else {
                let message =
                    format!("{host} is loopback and loopback access is disabled in settings");
                self.reject(&host, &message, Vec::new());
                Err(Error::Scope(message))
            };
        }

        // A rule may name the host directly. The lookup still runs so the pin
        // and the recorded addresses describe what will actually be dialled.
        let direct = self
            .rules
            .iter()
            .find(|rule| rule.matches_host(&host))
            .cloned();

        let addresses = match self.resolve(&host) {
            Ok(addresses) => addresses,
            Err(err) => {
                self.reject(&host, &err.to_string(), Vec::new());
                return Err(err);
            }
        };
        if addresses.is_empty() {
            let message = format!("{host} resolved to no addresses");
            self.reject(&host, &message, Vec::new());
            return Err(Error::Scope(message));
        }
        for address in &addresses {
            if let Some(reason) = special_use(*address) {
                let message = format!("{host} resolves to {address}, {reason}");
                self.reject(&host, &message, addresses.clone());
                return Err(Error::Scope(message));
            }
            if address.is_loopback() && !self.allow_loopback {
                let message = format!(
                    "{host} resolves to loopback address {address}, which is disabled in settings"
                );
                self.reject(&host, &message, addresses.clone());
                return Err(Error::Scope(message));
            }
        }

        // DNS pinning: the first answer is the only one this process will use.
        // Service endpoints are exempt because CDN address sets rotate between
        // lookups; the host itself is fixed by configuration and the name is
        // what was authorized.
        {
            let mut pins = self.pins.lock().unwrap_or_else(|err| err.into_inner());
            match pins.get(&host) {
                Some(pinned) if pinned != &addresses => {
                    let message = format!(
                        "{host} now resolves to {} but was pinned to {}; refusing to follow the change",
                        join_addresses(&addresses),
                        join_addresses(pinned)
                    );
                    self.reject(&host, &message, addresses);
                    return Err(Error::Scope(message));
                }
                Some(_) => {}
                None => {
                    pins.insert(host.clone(), addresses.clone());
                }
            }
        }

        let auth = if let Some(rule) = direct {
            let reason = match &rule {
                Rule::Exact(value) => AllowReason::ExactRule(value.clone()),
                Rule::Wildcard(value) => AllowReason::WildcardRule(value.clone()),
                Rule::Cidr { .. } => unreachable!("a CIDR rule cannot match a host name"),
            };
            Authorization {
                host: host.clone(),
                addresses: addresses.clone(),
                rule: rule.to_string(),
                resolved: true,
            }
            .tap_accept(self, reason)
        } else {
            // No host rule: every resolved address must fall inside authorized
            // CIDRs. This never widens the scope - the address itself is in it.
            let mut matched_rules = Vec::new();
            for address in &addresses {
                let Some(rule) = self
                    .rules
                    .iter()
                    .find(|rule| rule.contains_address(*address))
                else {
                    let message = format!(
                        "{host} ({address}) is not in the authorized scope ({} entries); add the host or its network in settings",
                        self.rules.len()
                    );
                    self.reject(&host, &message, addresses.clone());
                    return Err(Error::Scope(message));
                };
                matched_rules.push(rule.to_string());
            }
            matched_rules.sort();
            matched_rules.dedup();
            Authorization {
                host: host.clone(),
                addresses: addresses.clone(),
                rule: matched_rules.join(", "),
                resolved: true,
            }
            .tap_accept(self, AllowReason::ResolvedIntoRules(matched_rules))
        };
        Ok(auth)
    }

    /// Authorizes a host name that will be sent to a resolver or carried in a
    /// query, without requiring the name itself to resolve.
    ///
    /// DNS records such as TXT or MX routinely live on names with no A/AAAA
    /// record, so resolution must not decide whether reconnaissance of an
    /// authorized domain is possible. Only explicit host rules can authorize a
    /// name here; a bare CIDR cannot, because there is no address to compare.
    pub fn authorize_name(&self, target: &str) -> Result<Authorization> {
        let host = normalize_host(target);
        if host.is_empty() {
            self.reject(target, "target host is empty", Vec::new());
            return Err(Error::bad("target", "target host is empty"));
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            return self.authorize_address(&host, address);
        }
        if is_loopback_name(&host) {
            return if self.allow_loopback {
                let auth = Authorization {
                    host: host.clone(),
                    addresses: Vec::new(),
                    rule: "loopback".to_string(),
                    resolved: false,
                };
                self.accept(&auth, AllowReason::Loopback);
                Ok(auth)
            } else {
                let message =
                    format!("{host} is loopback and loopback access is disabled in settings");
                self.reject(&host, &message, Vec::new());
                Err(Error::Scope(message))
            };
        }
        if let Some(rule) = self.rules.iter().find(|rule| rule.matches_host(&host)) {
            let rule_text = rule.to_string();
            let reason = match rule {
                Rule::Exact(value) => AllowReason::ExactRule(value.clone()),
                Rule::Wildcard(value) => AllowReason::WildcardRule(value.clone()),
                Rule::Cidr { .. } => AllowReason::CidrRule(rule_text.clone()),
            };
            let auth = Authorization {
                host: host.clone(),
                addresses: Vec::new(),
                rule: rule_text,
                resolved: false,
            };
            self.accept(&auth, reason);
            return Ok(auth);
        }
        let message = format!(
            "{host} is not named in the authorized scope; add the host or a *.suffix wildcard (a CIDR alone cannot authorize a name with no resolvable address)"
        );
        self.reject(&host, &message, Vec::new());
        Err(Error::Scope(message))
    }

    fn authorize_address(&self, host: &str, address: IpAddr) -> Result<Authorization> {
        if address.is_loopback() {
            return if self.allow_loopback {
                let auth = Authorization {
                    host: host.to_string(),
                    addresses: vec![address],
                    rule: "loopback".to_string(),
                    resolved: false,
                };
                self.accept(&auth, AllowReason::Loopback);
                Ok(auth)
            } else {
                let message =
                    format!("{host} is loopback and loopback access is disabled in settings");
                self.reject(host, &message, vec![address]);
                Err(Error::Scope(message))
            };
        }
        if let Some(reason) = special_use(address) {
            let message = format!("{host} is {reason} and can never be a scope target");
            self.reject(host, &message, vec![address]);
            return Err(Error::Scope(message));
        }
        if let Some(rule) = self.rules.iter().find(|rule| rule.matches_host(host)) {
            let rule_text = rule.to_string();
            let auth = Authorization {
                host: host.to_string(),
                addresses: vec![address],
                rule: rule_text.clone(),
                resolved: false,
            };
            let reason = match rule {
                Rule::Exact(value) => AllowReason::ExactRule(value.clone()),
                Rule::Wildcard(value) => AllowReason::WildcardRule(value.clone()),
                Rule::Cidr { .. } => AllowReason::CidrRule(rule_text),
            };
            self.accept(&auth, reason);
            return Ok(auth);
        }
        let message = format!(
            "{host} is not in the authorized scope ({} entries); add it in settings first",
            self.rules.len()
        );
        self.reject(host, &message, vec![address]);
        Err(Error::Scope(message))
    }

    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        (self.resolver)(host)
    }

    fn accept(&self, auth: &Authorization, reason: AllowReason) {
        let detail = if auth.addresses.is_empty() {
            String::new()
        } else {
            format!(" -> {}", join_addresses(&auth.addresses))
        };
        self.log.push(
            Level::Info,
            "scope",
            format!("allow {} [{reason}]{detail}", auth.host),
        );
        self.record(Decision {
            at: SystemTime::now(),
            target: auth.host.clone(),
            allowed: true,
            reason: reason.to_string(),
            addresses: auth.addresses.clone(),
        });
    }

    fn reject(&self, target: &str, reason: &str, addresses: Vec<IpAddr>) {
        let text = if addresses.is_empty() {
            format!("deny {target} [{reason}]")
        } else {
            format!("deny {target} [{}] {reason}", join_addresses(&addresses))
        };
        self.log.push(Level::Warn, "scope", text);
        self.record(Decision {
            at: SystemTime::now(),
            target: target.to_string(),
            allowed: false,
            reason: reason.to_string(),
            addresses,
        });
    }

    fn record(&self, decision: Decision) {
        let mut ring = self.decisions.lock().unwrap_or_else(|err| err.into_inner());
        ring.push(decision);
        if ring.len() > DECISION_RING {
            let excess = ring.len() - DECISION_RING;
            ring.drain(0..excess);
        }
    }

    /// Most recent decisions, oldest first.
    pub fn decisions(&self) -> Vec<Decision> {
        self.decisions
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// The newest decision, used by the engine to persist an audit trail
    /// without cloning the entire ring.
    pub fn last_decision(&self) -> Option<Decision> {
        self.decisions
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .last()
            .cloned()
    }
}

trait TapAccept {
    fn tap_accept(self, service: &ScopeService, reason: AllowReason) -> Self;
}

impl TapAccept for Authorization {
    fn tap_accept(self, service: &ScopeService, reason: AllowReason) -> Self {
        service.accept(&self, reason);
        self
    }
}

fn system_resolver(host: &str) -> Result<Vec<IpAddr>> {
    let mut addresses: Vec<IpAddr> = (host, 0u16)
        .to_socket_addrs()
        .map_err(|err| Error::Net(format!("could not resolve {host}: {err}")))?
        .map(|address| address.ip())
        .collect();
    addresses.sort();
    addresses.dedup();
    Ok(addresses)
}

/// Removes scheme, credentials, path, query and port, and lowercases the result.
pub fn normalize_host(input: &str) -> String {
    let mut text = input.trim();
    if let Some(index) = text.find("://") {
        text = &text[index + 3..];
    }
    if let Some(index) = text.find(['/', '?', '#']) {
        text = &text[..index];
    }
    if let Some((_, host)) = text.rsplit_once('@') {
        text = host;
    }
    let text = text.trim();
    let text = if let Some(stripped) = text.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else if text.matches(':').count() == 1 {
        text.rsplit_once(':').map(|(host, _)| host).unwrap_or(text)
    } else {
        text
    };
    text.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_loopback_name(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

/// Returns a human description for addresses that are never valid targets.
pub fn special_use(address: IpAddr) -> Option<&'static str> {
    match address {
        IpAddr::V4(v4) => special_v4(v4),
        IpAddr::V6(v6) => special_v6(v6),
    }
}

fn special_v4(address: Ipv4Addr) -> Option<&'static str> {
    if address.is_unspecified() {
        Some("the unspecified address 0.0.0.0")
    } else if address.is_multicast() {
        Some("a multicast address")
    } else if address.is_broadcast() {
        Some("the broadcast address")
    } else if address.is_link_local() {
        Some("a link-local address")
    } else {
        None
    }
}

fn special_v6(address: Ipv6Addr) -> Option<&'static str> {
    if address.is_unspecified() {
        Some("the unspecified address ::")
    } else if address.is_multicast() {
        Some("a multicast address")
    } else if (address.segments()[0] & 0xffc0) == 0xfe80 {
        Some("a link-local address")
    } else {
        None
    }
}

/// True when address is inside network/prefix. Host bits are ignored.
pub fn cidr_contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(net), IpAddr::V4(addr)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            u32::from(net) & mask == u32::from(addr) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            u128::from(net) & mask == u128::from(addr) & mask
        }
        _ => false,
    }
}

fn join_addresses(addresses: &[IpAddr]) -> String {
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod preset_tests {
    use super::*;

    #[test]
    fn every_lab_preset_parses() {
        for (name, entries, _) in LAB_PRESETS {
            assert!(!entries.is_empty(), "{name} has no entries");
            for entry in *entries {
                assert!(Rule::parse(entry).is_some(), "{name}: {entry}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn service(entries: &[&str], loopback: bool) -> ScopeService {
        let log = Arc::new(LogBus::new(256));
        let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();
        ScopeService::new(&entries, loopback, log)
    }

    fn fake(entries: &[&str], loopback: bool, answers: Vec<Vec<IpAddr>>) -> ScopeService {
        let log = Arc::new(LogBus::new(256));
        let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();
        let rules: Vec<Rule> = entries
            .iter()
            .filter_map(|entry| Rule::parse(entry))
            .collect();
        let calls = Arc::new(AtomicUsize::new(0));
        ScopeService::with_resolver(
            rules,
            loopback,
            log,
            Box::new(move |_host| {
                let index = calls.fetch_add(1, Ordering::SeqCst).min(answers.len() - 1);
                Ok(answers[index].clone())
            }),
        )
    }

    #[test]
    fn normalizes_hosts() {
        assert_eq!(
            normalize_host("https://Example.COM/path?q=1"),
            "example.com"
        );
        assert_eq!(
            normalize_host("user:pw@host.example:8443/x"),
            "host.example"
        );
        assert_eq!(normalize_host("[::1]:8080"), "::1");
        assert_eq!(normalize_host("example.com."), "example.com");
    }

    #[test]
    fn parses_rules() {
        assert_eq!(
            Rule::parse("example.com"),
            Some(Rule::Exact("example.com".into()))
        );
        assert_eq!(
            Rule::parse("*.lab.internal"),
            Some(Rule::Wildcard("lab.internal".into()))
        );
        assert_eq!(
            Rule::parse("10.0.0.0/24"),
            Some(Rule::Cidr {
                network: "10.0.0.0".parse().unwrap(),
                prefix: 24
            })
        );
        assert!(Rule::parse("10.0.0.0/33").is_none());
        assert!(Rule::parse("a.*.example").is_none());
        assert!(Rule::parse("   ").is_none());
    }

    #[test]
    fn exact_wildcard_and_cidr_literals() {
        let scope = fake(
            &[
                "example.com",
                "*.lab.internal",
                "10.0.0.0/24",
                "2001:db8::/32",
            ],
            false,
            vec![vec!["203.0.113.10".parse().unwrap()]],
        );
        assert!(scope.authorize("example.com").is_ok());
        assert!(scope.authorize("https://example.com/login").is_ok());
        assert!(scope.authorize("a.lab.internal").is_ok());
        assert!(scope.authorize("lab.internal").is_ok());
        assert!(scope.authorize("10.0.0.7").is_ok());
        assert!(scope.authorize("10.0.1.7").is_err());
        assert!(scope.authorize("2001:db8:1::1").is_ok());
        assert!(scope.authorize("2001:db9::1").is_err());
        assert!(scope.authorize("other.example").is_err());
    }

    #[test]
    fn loopback_policy() {
        assert!(service(&[], true).authorize("127.0.0.1").is_ok());
        assert!(service(&[], true).authorize("localhost").is_ok());
        assert!(service(&[], false).authorize("127.0.0.1").is_err());
        assert!(service(&[], false).authorize("::1").is_err());
        assert!(service(&[], false).authorize("localhost").is_err());
    }

    #[test]
    fn special_use_addresses_never_pass() {
        let scope = service(&["0.0.0.0/0", "::/0"], true);
        assert!(scope.authorize("0.0.0.0").is_err());
        assert!(scope.authorize("ff02::1").is_err());
        assert!(scope.authorize("169.254.1.1").is_err());
        assert!(scope.authorize("255.255.255.255").is_err());
    }

    #[test]
    fn hostname_resolves_into_cidr() {
        let scope = fake(
            &["10.0.0.0/24"],
            false,
            vec![vec!["10.0.0.5".parse().unwrap()]],
        );
        let auth = scope.authorize("target.lab").unwrap();
        assert_eq!(auth.addresses, vec!["10.0.0.5".parse::<IpAddr>().unwrap()]);
        assert!(auth.resolved);
    }

    #[test]
    fn hostname_outside_cidr_is_denied() {
        let scope = fake(
            &["10.0.0.0/24"],
            false,
            vec![vec!["10.0.9.5".parse().unwrap()]],
        );
        assert!(scope.authorize("target.lab").is_err());
    }

    #[test]
    fn dns_rebinding_is_refused_after_pin() {
        let scope = fake(
            &["*.lab.internal"],
            false,
            vec![
                vec!["10.0.0.5".parse().unwrap()],
                vec!["10.0.0.6".parse().unwrap()],
            ],
        );
        assert!(scope.authorize("box.lab.internal").is_ok());
        let err = scope.authorize("box.lab.internal").unwrap_err();
        assert!(err.to_string().contains("pinned"), "{err}");
    }

    #[test]
    fn loopback_answer_is_refused_when_disabled() {
        let scope = fake(
            &["*.lab.internal"],
            false,
            vec![vec!["127.0.0.1".parse().unwrap()]],
        );
        assert!(scope.authorize("box.lab.internal").is_err());
    }

    #[test]
    fn decisions_are_recorded() {
        let scope = service(&["example.com"], false);
        assert!(scope.authorize("example.com").is_ok());
        let _ = scope.authorize("blocked.example");
        let decisions = scope.decisions();
        assert_eq!(decisions.len(), 2);
        assert!(decisions[0].allowed);
        assert!(!decisions[1].allowed);
        assert_eq!(decisions[1].target, "blocked.example");
    }

    #[test]
    fn name_only_authorization_does_not_need_dns() {
        let scope = service(&["*.example.com", "10.0.0.0/24"], false);
        assert!(scope.authorize_name("_dmarc.example.com").is_ok());
        assert!(scope.authorize_name("mail.example.com").is_ok());
        assert!(scope.authorize_name("other.test").is_err());
        assert!(scope.authorize_name("10.0.0.5").is_ok());
    }

    #[test]
    fn cidr_boundaries_are_exact() {
        let net: IpAddr = "192.168.4.0".parse().unwrap();
        assert!(cidr_contains(net, 24, "192.168.4.255".parse().unwrap()));
        assert!(!cidr_contains(net, 24, "192.168.5.0".parse().unwrap()));
        assert!(cidr_contains(
            "2001:db8::".parse().unwrap(),
            32,
            "2001:db8:1::1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "2001:db8::".parse().unwrap(),
            32,
            "2001:db9::1".parse().unwrap()
        ));
    }
}
