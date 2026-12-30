//! Reconnaissance modules: address, e-mail and telephone intelligence.
//!
//! These work on values the operator already holds: they classify an address,
//! validate syntax, and use the native DNS client for MX/PTR records. Nothing
//! here sweeps ranges, validates mailboxes by SMTP probing or contacts a third
//! party API.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::net::dns::{self, Record};

// ---------------------------------------------------------------------------
// shared: DNS helpers
// ---------------------------------------------------------------------------

/// Resolves `name`/`qtype` with the configured resolver, falling back to the
/// resolvers reported by the operating system.
async fn resolve(ctx: &ModuleContext, name: &str, qtype: u16) -> Result<(Vec<Record>, Duration)> {
    let cfg = ctx.config();
    let timeout = Duration::from_millis(cfg.connect_timeout_ms.clamp(250, 10_000));
    let mut servers: Vec<IpAddr> = Vec::new();
    if let Some(server) = cfg
        .dns_resolver
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .and_then(|text| text.parse::<IpAddr>().ok())
    {
        servers.push(server);
    }
    if servers.is_empty() {
        servers.extend(dns::system_resolvers().0);
    }

    let mut last = Error::Dns("no resolver available".to_string());
    for server in servers {
        ctx.check()?;
        match dns::query(server, name, qtype, timeout).await {
            Ok(result) => return Ok(result),
            Err(err) => last = err,
        }
    }
    Err(last)
}

// ---------------------------------------------------------------------------
// recon.ip
// ---------------------------------------------------------------------------

static IP_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "ip",
        label: "Address",
        kind: ParamKind::Text,
        default: "127.0.0.1",
        help: "IPv4 or IPv6 literal to classify. No packets are sent.",
    },
    ParamSpec {
        key: "reverse",
        label: "Reverse DNS",
        kind: ParamKind::Bool,
        default: "true",
        help: "Look up the PTR record through your configured resolver.",
    },
];

static IP_META: ModuleMeta = ModuleMeta {
    id: "recon.ip",
    name: "Address intelligence",
    category: Category::Network,
    summary: "Classifies an address (scope, special-use ranges, numeric forms) and resolves its PTR record.",
    params: &IP_PARAMS,
};

pub struct IpIntel;

fn scope_of(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_loopback() {
                "loopback"
            } else if v4.is_private() {
                "private (RFC 1918)"
            } else if v4.is_link_local() {
                "link-local (169.254/16)"
            } else if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                "carrier-grade NAT (100.64/10)"
            } else if v4.is_multicast() {
                "multicast (224/4)"
            } else if v4.is_broadcast() {
                "broadcast"
            } else if octets[0] == 0 {
                "unspecified (0/8)"
            } else if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
                "documentation (TEST-NET-1)"
            } else if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                "benchmarking (RFC 2544)"
            } else if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
                "documentation (TEST-NET-2)"
            } else if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
                "documentation (TEST-NET-3)"
            } else if octets[0] >= 240 || (octets[0] == 255) {
                "reserved (240/4)"
            } else {
                "globally routable"
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if v6.is_loopback() {
                "loopback"
            } else if v6.is_unspecified() {
                "unspecified"
            } else if v6.is_multicast() {
                "multicast (ff00::/8)"
            } else if first & 0xfe00 == 0xfc00 {
                "unique local (fc00::/7)"
            } else if first & 0xffc0 == 0xfe80 {
                "link-local (fe80::/10)"
            } else if first == 0x2001 && v6.segments()[1] == 0x0db8 {
                "documentation (2001:db8::/32)"
            } else if v6.to_ipv4_mapped().is_some() {
                "IPv4-mapped"
            } else {
                "globally routable"
            }
        }
    }
}

#[async_trait]
impl Module for IpIntel {
    fn meta(&self) -> &'static ModuleMeta {
        &IP_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let raw = params.str("ip")?;
        let ip: IpAddr = raw
            .parse()
            .map_err(|_| Error::bad("ip", format!("`{raw}` is not an IPv4 or IPv6 address")))?;
        ctx.authorize(&ip.to_string())?;
        let reverse = params.bool_or("reverse", true);

        let mut out = ModuleOutput::new();
        out.push(Finding::info("address", ip.to_string()));
        out.push(Finding::info(
            "version",
            if ip.is_ipv4() { "IPv4" } else { "IPv6" },
        ));
        out.push(Finding::ok("scope", scope_of(ip)));

        match ip {
            IpAddr::V4(v4) => {
                let numeric = u32::from(v4);
                out.push(Finding::info("decimal", numeric.to_string()));
                out.push(Finding::info("hex", format!("0x{numeric:08x}")));
                let octets = v4.octets();
                out.push(Finding::info(
                    "octets",
                    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
                ));
                out.push(Finding::info(
                    "classful",
                    match octets[0] {
                        1..=126 => "class A",
                        128..=191 => "class B",
                        192..=223 => "class C",
                        224..=239 => "class D (multicast)",
                        _ => "class E (reserved)",
                    },
                ));
            }
            IpAddr::V6(v6) => {
                out.push(Finding::info("compressed", v6.to_string()));
                out.push(Finding::info(
                    "segments",
                    v6.segments()
                        .iter()
                        .map(|segment| format!("{segment:04x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                ));
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    out.push(Finding::info("mapped v4", mapped.to_string()));
                }
            }
        }

        if let Some(name) = dns::reverse_name(&ip.to_string()) {
            out.push(Finding::info("ptrs name", name.clone()));
            if reverse {
                match resolve(ctx, &name, dns::TYPE_PTR).await {
                    Ok((records, elapsed)) => {
                        out.note(format!(
                            "PTR answered in {:.0} ms",
                            elapsed.as_secs_f64() * 1000.0
                        ));
                        if records.is_empty() {
                            out.push(Finding::warn("ptr", "no PTR record published"));
                        }
                        for record in records.iter() {
                            out.push(Finding::ok("ptr", record.value.clone()));
                        }
                    }
                    Err(err) => out.push(Finding::warn("ptr", err.brief())),
                }
            }
        }

        let data = json!({
            "address": ip.to_string(),
            "scope": scope_of(ip),
            "version": if ip.is_ipv4() { 4 } else { 6 },
        });
        Ok(out.with_data(data))
    }
}

// ---------------------------------------------------------------------------
// recon.email
// ---------------------------------------------------------------------------

static EMAIL_PARAMS: [ParamSpec; 3] = [
    ParamSpec {
        key: "email",
        label: "Address",
        kind: ParamKind::Text,
        default: "user@example.com",
        help: "The address to analyse. No mail is sent and no mailbox is probed.",
    },
    ParamSpec {
        key: "dns",
        label: "Resolve MX",
        kind: ParamKind::Bool,
        default: "true",
        help: "Look up mail exchangers for the domain.",
    },
    ParamSpec {
        key: "resolver",
        label: "Note",
        kind: ParamKind::Text,
        default: "",
        help: "Optional note stored with the result (the resolver comes from settings).",
    },
];

static EMAIL_META: ModuleMeta = ModuleMeta {
    id: "recon.email",
    name: "E-mail intelligence",
    category: Category::Network,
    summary: "Validates address syntax, checks disposable and role mailboxes, resolves MX and derives the avatar hash.",
    params: &EMAIL_PARAMS,
};

pub struct EmailIntel;

/// Domains that hand out throwaway inboxes; used only to label a result.
pub(crate) const DISPOSABLE: [&str; 28] = [
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "throwawaymail.com",
    "yopmail.com",
    "sharklasers.com",
    "trashmail.com",
    "getnada.com",
    "dispostable.com",
    "maildrop.cc",
    "mintemail.com",
    "spamgourmet.com",
    "mailnesia.com",
    "fakeinbox.com",
    "emailondeck.com",
    "moakt.com",
    "tmail.ws",
    "tempr.email",
    "discard.email",
    "mohmal.com",
    "burnermail.io",
    "inboxkitten.com",
    "mailcatch.com",
    "spambox.us",
    "tempmailo.com",
    "1secmail.com",
];

/// Shared/role mailboxes: no useful owner attribution.
pub(crate) const ROLE: [&str; 16] = [
    "admin",
    "administrator",
    "postmaster",
    "hostmaster",
    "webmaster",
    "abuse",
    "security",
    "noc",
    "support",
    "info",
    "sales",
    "billing",
    "contact",
    "hello",
    "privacy",
    "dpo",
];

pub(crate) fn validate_email(input: &str) -> std::result::Result<(&str, &str), String> {
    let text = input.trim();
    if text.len() > 254 {
        return Err("address exceeds 254 characters".to_string());
    }
    let (local, domain) = text
        .rsplit_once('@')
        .ok_or_else(|| "address has no `@`".to_string())?;
    if local.is_empty() || domain.is_empty() {
        return Err("address needs a local part and a domain".to_string());
    }
    if local.len() > 64 {
        return Err("local part exceeds 64 characters".to_string());
    }
    let quoted = local.starts_with('"') && local.ends_with('"') && local.len() >= 2;
    if !quoted {
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            return Err("local part has a misplaced dot".to_string());
        }
        let allowed = |ch: char| ch.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(ch);
        if !local.chars().all(allowed) {
            return Err("local part contains an unsupported character".to_string());
        }
    }
    if domain.starts_with('[') {
        return Err("domain literals are not resolved here".to_string());
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err("domain has a misplaced dot".to_string());
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("domain needs at least one dot".to_string());
    }
    for label in labels.iter() {
        if label.is_empty() || label.len() > 63 {
            return Err("domain label is empty or longer than 63 characters".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain label starts or ends with a hyphen".to_string());
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return Err("domain contains a non-ASCII label (punycode not applied)".to_string());
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return Err("top-level domain looks invalid".to_string());
    }
    Ok((local, domain))
}

#[async_trait]
impl Module for EmailIntel {
    fn meta(&self) -> &'static ModuleMeta {
        &EMAIL_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let raw = params.str("email")?;
        let use_dns = params.bool_or("dns", true);
        let mut out = ModuleOutput::new();

        let (local, domain) = match validate_email(raw) {
            Ok(parts) => {
                out.push(Finding::ok("syntax", "address is well formed"));
                parts
            }
            Err(reason) => {
                out.push(Finding::high("syntax", reason.clone()));
                out.note("the address was rejected before any lookup");
                return Ok(out.with_data(json!({"valid": false, "reason": reason})));
            }
        };

        let domain_lower = domain.to_ascii_lowercase();
        if use_dns {
            ctx.authorize_name(&domain_lower)?;
        }
        let local_lower = local.to_ascii_lowercase();
        out.push(Finding::info("local part", local_lower.clone()));
        out.push(Finding::info("domain", domain_lower.clone()));

        if DISPOSABLE.contains(&domain_lower.as_str()) {
            out.push(Finding::warn(
                "disposable",
                "domain is a known throwaway inbox provider",
            ));
        } else {
            out.push(Finding::ok("disposable", "not a known throwaway provider"));
        }

        if ROLE.contains(&local_lower.as_str()) {
            out.push(Finding::warn(
                "role mailbox",
                "local part is a shared/role name, not a person",
            ));
        }

        // Gravatar-style avatar identifier: MD5 of the normalised address.
        let normalised = format!("{local_lower}@{domain_lower}");
        let digest = md5_hex(&normalised);
        out.push(Finding::info("avatar hash", digest));

        let mut mx_hosts: Vec<String> = Vec::new();
        if use_dns {
            match resolve(ctx, &domain_lower, dns::TYPE_MX).await {
                Ok((records, elapsed)) => {
                    out.note(format!(
                        "MX answered in {:.0} ms",
                        elapsed.as_secs_f64() * 1000.0
                    ));
                    if records.is_empty() {
                        out.push(Finding::warn(
                            "mx",
                            "no MX records: the domain does not advertise mail service",
                        ));
                    } else {
                        let mut exchanges: Vec<&Record> = records.iter().collect();
                        exchanges.sort_by_key(|record| {
                            record
                                .value
                                .split_whitespace()
                                .next()
                                .and_then(|value| value.parse::<u32>().ok())
                                .unwrap_or(u32::MAX)
                        });
                        for record in exchanges.iter().take(4) {
                            mx_hosts.push(record.value.clone());
                            out.push(Finding::ok("mx", record.value.clone()));
                        }
                    }
                }
                Err(err) => out.push(Finding::warn("mx", err.brief())),
            }

            // Sender policy: SPF and DMARC live in TXT records and are what
            // actually decide whether the domain's mail can be spoofed.
            match resolve(ctx, &domain_lower, dns::TYPE_TXT).await {
                Ok((records, _)) => {
                    let spf: Vec<&Record> = records
                        .iter()
                        .filter(|record| record.value.to_ascii_lowercase().starts_with("v=spf1"))
                        .collect();
                    if spf.is_empty() {
                        out.push(Finding::warn("spf", "no SPF record published"));
                    }
                    for record in spf.iter().take(2) {
                        let lower = record.value.to_ascii_lowercase();
                        out.push(Finding::ok(
                            "spf",
                            crate::utils::truncate(&record.value, 110),
                        ));
                        if lower.contains("-all") {
                            out.push(Finding::ok("spf policy", "hard fail (-all)"));
                        } else if lower.contains("~all") {
                            out.push(Finding::warn("spf policy", "soft fail (~all)"));
                        } else if lower.contains("?all") {
                            out.push(Finding::warn("spf policy", "neutral (?all)"));
                        }
                    }
                }
                Err(err) => out.push(Finding::warn("spf", err.brief())),
            }

            let dmarc_name = format!("_dmarc.{domain_lower}");
            match resolve(ctx, &dmarc_name, dns::TYPE_TXT).await {
                Ok((records, _)) => {
                    let dmarc: Vec<&Record> = records
                        .iter()
                        .filter(|record| record.value.to_ascii_lowercase().starts_with("v=dmarc1"))
                        .collect();
                    if dmarc.is_empty() {
                        out.push(Finding::warn(
                            "dmarc",
                            "no DMARC record at _dmarc: receivers get no policy",
                        ));
                    }
                    for record in dmarc.iter().take(1) {
                        out.push(Finding::ok(
                            "dmarc",
                            crate::utils::truncate(&record.value, 110),
                        ));
                    }
                }
                Err(err) => out.push(Finding::warn("dmarc", err.brief())),
            }

            let joined = mx_hosts.join(" ").to_ascii_lowercase();
            if joined.contains("google.com") || joined.contains("googlemail") {
                out.push(Finding::info("mail provider", "Google Workspace"));
            } else if joined.contains("outlook.com") || joined.contains("protection.outlook") {
                out.push(Finding::info("mail provider", "Microsoft 365"));
            } else if joined.contains("mailgun") {
                out.push(Finding::info("mail provider", "Mailgun"));
            }
        }

        Ok(out.with_data(json!({
            "valid": true,
            "local": local_lower,
            "domain": domain_lower,
            "avatar_hash": normalised_md5(&normalised),
            "disposable": DISPOSABLE.contains(&domain_lower.as_str()),
        })))
    }
}

fn md5_hex(text: &str) -> String {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

fn normalised_md5(text: &str) -> String {
    md5_hex(text)
}

// ---------------------------------------------------------------------------
// recon.phone
// ---------------------------------------------------------------------------

static PHONE_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "number",
        label: "Number",
        kind: ParamKind::Text,
        default: "+1 415 555 2671",
        help: "Pasted number in international or national form.",
    },
    ParamSpec {
        key: "region",
        label: "Default region",
        kind: ParamKind::Text,
        default: "US",
        help: "Two-letter region applied when the number has no country code.",
    },
];

static PHONE_META: ModuleMeta = ModuleMeta {
    id: "recon.phone",
    name: "Telephone intelligence",
    category: Category::Network,
    summary: "Normalises a number to E.164, identifies the country and checks the national length and line type.",
    params: &PHONE_PARAMS,
};

pub struct PhoneIntel;

pub(crate) struct Country {
    pub(crate) code: &'static str,
    pub(crate) iso: &'static str,
    pub(crate) name: &'static str,
    pub(crate) lengths: &'static [usize],
    pub(crate) trunk: &'static str,
}

/// Dialling codes with their national significant number lengths. Lengths are
/// ranges because several countries use more than one.
const COUNTRIES: &[Country] = &[
    Country {
        code: "1",
        iso: "US",
        name: "United States / Canada",
        lengths: &[10],
        trunk: "1",
    },
    Country {
        code: "20",
        iso: "EG",
        name: "Egypt",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "27",
        iso: "ZA",
        name: "South Africa",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "30",
        iso: "GR",
        name: "Greece",
        lengths: &[10],
        trunk: "",
    },
    Country {
        code: "31",
        iso: "NL",
        name: "Netherlands",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "32",
        iso: "BE",
        name: "Belgium",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "33",
        iso: "FR",
        name: "France",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "34",
        iso: "ES",
        name: "Spain",
        lengths: &[9],
        trunk: "",
    },
    Country {
        code: "36",
        iso: "HU",
        name: "Hungary",
        lengths: &[9],
        trunk: "06",
    },
    Country {
        code: "39",
        iso: "IT",
        name: "Italy",
        lengths: &[9, 10],
        trunk: "",
    },
    Country {
        code: "40",
        iso: "RO",
        name: "Romania",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "41",
        iso: "CH",
        name: "Switzerland",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "43",
        iso: "AT",
        name: "Austria",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "44",
        iso: "GB",
        name: "United Kingdom",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "45",
        iso: "DK",
        name: "Denmark",
        lengths: &[8],
        trunk: "",
    },
    Country {
        code: "46",
        iso: "SE",
        name: "Sweden",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "47",
        iso: "NO",
        name: "Norway",
        lengths: &[8],
        trunk: "",
    },
    Country {
        code: "48",
        iso: "PL",
        name: "Poland",
        lengths: &[9],
        trunk: "",
    },
    Country {
        code: "49",
        iso: "DE",
        name: "Germany",
        lengths: &[10, 11],
        trunk: "0",
    },
    Country {
        code: "52",
        iso: "MX",
        name: "Mexico",
        lengths: &[10],
        trunk: "",
    },
    Country {
        code: "55",
        iso: "BR",
        name: "Brazil",
        lengths: &[10, 11],
        trunk: "",
    },
    Country {
        code: "60",
        iso: "MY",
        name: "Malaysia",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "61",
        iso: "AU",
        name: "Australia",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "62",
        iso: "ID",
        name: "Indonesia",
        lengths: &[9, 10, 11],
        trunk: "0",
    },
    Country {
        code: "63",
        iso: "PH",
        name: "Philippines",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "64",
        iso: "NZ",
        name: "New Zealand",
        lengths: &[8, 9],
        trunk: "0",
    },
    Country {
        code: "65",
        iso: "SG",
        name: "Singapore",
        lengths: &[8],
        trunk: "",
    },
    Country {
        code: "66",
        iso: "TH",
        name: "Thailand",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "81",
        iso: "JP",
        name: "Japan",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "82",
        iso: "KR",
        name: "South Korea",
        lengths: &[9, 10],
        trunk: "0",
    },
    Country {
        code: "84",
        iso: "VN",
        name: "Vietnam",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "86",
        iso: "CN",
        name: "China",
        lengths: &[11],
        trunk: "0",
    },
    Country {
        code: "90",
        iso: "TR",
        name: "Turkey",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "91",
        iso: "IN",
        name: "India",
        lengths: &[10],
        trunk: "",
    },
    Country {
        code: "92",
        iso: "PK",
        name: "Pakistan",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "94",
        iso: "LK",
        name: "Sri Lanka",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "234",
        iso: "NG",
        name: "Nigeria",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "254",
        iso: "KE",
        name: "Kenya",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "351",
        iso: "PT",
        name: "Portugal",
        lengths: &[9],
        trunk: "",
    },
    Country {
        code: "353",
        iso: "IE",
        name: "Ireland",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "358",
        iso: "FI",
        name: "Finland",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "370",
        iso: "LT",
        name: "Lithuania",
        lengths: &[8],
        trunk: "0",
    },
    Country {
        code: "371",
        iso: "LV",
        name: "Latvia",
        lengths: &[8],
        trunk: "",
    },
    Country {
        code: "372",
        iso: "EE",
        name: "Estonia",
        lengths: &[7, 8],
        trunk: "",
    },
    Country {
        code: "374",
        iso: "AM",
        name: "Armenia",
        lengths: &[8],
        trunk: "",
    },
    Country {
        code: "375",
        iso: "BY",
        name: "Belarus",
        lengths: &[9],
        trunk: "8",
    },
    Country {
        code: "380",
        iso: "UA",
        name: "Ukraine",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "420",
        iso: "CZ",
        name: "Czechia",
        lengths: &[9],
        trunk: "",
    },
    Country {
        code: "852",
        iso: "HK",
        name: "Hong Kong",
        lengths: &[8],
        trunk: "",
    },
    Country {
        code: "880",
        iso: "BD",
        name: "Bangladesh",
        lengths: &[10],
        trunk: "0",
    },
    Country {
        code: "886",
        iso: "TW",
        name: "Taiwan",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "971",
        iso: "AE",
        name: "United Arab Emirates",
        lengths: &[9],
        trunk: "0",
    },
    Country {
        code: "972",
        iso: "IL",
        name: "Israel",
        lengths: &[9],
        trunk: "0",
    },
];

pub(crate) struct ParsedPhone {
    pub(crate) country: &'static Country,
    pub(crate) international: String,
    pub(crate) national: String,
    pub(crate) national_digits: String,
}

fn country_by_iso(iso: &str) -> Option<&'static Country> {
    let iso = iso.trim().to_ascii_uppercase();
    COUNTRIES.iter().find(|country| country.iso == iso)
}

/// Longest-prefix match so `+1` does not steal `+971` and `+852` resolves
/// before `+8`.
fn country_by_code(digits: &str) -> Option<(&'static Country, usize)> {
    let mut best: Option<(&'static Country, usize)> = None;
    for country in COUNTRIES {
        if digits.starts_with(country.code) {
            let length = country.code.len();
            if best.map(|(_, current)| length > current).unwrap_or(true) {
                best = Some((country, length));
            }
        }
    }
    best
}

pub(crate) fn parse_phone(raw: &str, region: &str) -> std::result::Result<ParsedPhone, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("number is empty".to_string());
    }
    let mut digits: String = trimmed.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err("number contains no digits".to_string());
    }

    let explicit = trimmed.starts_with('+') || trimmed.starts_with("00");
    if trimmed.starts_with("00") {
        digits = digits[2.min(digits.len())..].to_string();
    }

    let (country, code_len) = if explicit {
        country_by_code(&digits)
            .ok_or_else(|| format!("`+{digits}` does not start with a known country code"))?
    } else {
        let country =
            country_by_iso(region).ok_or_else(|| format!("unknown default region `{region}`"))?;
        // A national number often carries the trunk prefix; drop one of them.
        let mut body = digits.clone();
        if !country.trunk.is_empty() && body.starts_with(country.trunk) {
            let trunk = country.trunk;
            body = body[trunk.len()..].to_string();
        }
        if !country.lengths.contains(&body.len()) {
            // Fall back to the raw digits: some numbers omit the trunk prefix.
            if !country.lengths.contains(&digits.len()) {
                return Err(format!(
                    "`{digits}` is not a plausible {} national number (expected {} digits)",
                    country.name,
                    country
                        .lengths
                        .iter()
                        .map(|length| length.to_string())
                        .collect::<Vec<_>>()
                        .join(" or ")
                ));
            }
        }
        digits = body;

        let international = format!("+{}{}", country.code, digits);
        let national_digits = digits.clone();
        let national = format_national(country, &national_digits);
        return Ok(ParsedPhone {
            country,
            international,
            national,
            national_digits,
        });
    };

    if digits.len() <= code_len {
        return Err("number contains only a country code".to_string());
    }
    let national_digits = digits[code_len..].to_string();
    if !country.lengths.contains(&national_digits.len()) {
        return Err(format!(
            "`{}` has {} national digits; {} expects {}",
            national_digits,
            national_digits.len(),
            country.name,
            country
                .lengths
                .iter()
                .map(|length| length.to_string())
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    let international = format!("+{}{}", country.code, national_digits);
    let national = format_national(country, &national_digits);
    Ok(ParsedPhone {
        country,
        international,
        national,
        national_digits,
    })
}

fn slice(digits: &[char], start: usize, end: usize) -> String {
    digits[start.min(digits.len())..end.min(digits.len())]
        .iter()
        .collect()
}

/// Human national form. Grouping follows the familiar layout where it is known
/// and falls back to fixed blocks otherwise; `digits` is always ASCII.
fn format_national(country: &Country, national: &str) -> String {
    let digits: Vec<char> = national.chars().collect();
    let len = digits.len();
    let groups: Vec<String> = match country.iso {
        "US" | "CA" if len == 10 => vec![
            format!("({})", slice(&digits, 0, 3)),
            format!("{}-{}", slice(&digits, 3, 6), slice(&digits, 6, 10)),
        ],
        "GB" if len == 10 => vec![
            format!("0{}", slice(&digits, 0, 2)),
            slice(&digits, 2, 6),
            slice(&digits, 6, 10),
        ],
        "FR" | "BE" if len == 9 => vec![
            format!("0{}", slice(&digits, 0, 1)),
            slice(&digits, 1, 3),
            slice(&digits, 3, 5),
            slice(&digits, 5, 7),
            slice(&digits, 7, 9),
        ],
        "DE" | "AT" | "CH" if len == 10 => vec![
            format!("0{}", slice(&digits, 0, 3)),
            slice(&digits, 3, 6),
            slice(&digits, 6, 10),
        ],
        "IN" if len == 10 => vec![slice(&digits, 0, 5), slice(&digits, 5, 10)],
        _ => {
            let mut blocks: Vec<String> = Vec::new();
            let mut cursor = 0usize;
            while cursor < len {
                let end = (cursor + 3).min(len);
                blocks.push(slice(&digits, cursor, end));
                cursor = end;
            }
            let prefix = if country.trunk.is_empty() {
                String::new()
            } else {
                country.trunk.to_string()
            };
            if let Some(first) = blocks.first_mut() {
                *first = format!("{prefix}{first}").trim().to_string();
            }
            blocks
        }
    };
    groups.join(" ")
}

/// Line type from leading digits. This is a coarse prefix heuristic and the
/// finding says so: it is not a carrier lookup.
fn line_type(country: &Country, national: &str) -> &'static str {
    let first = national.chars().next().unwrap_or('0');
    match country.iso {
        "GB" => match first {
            '7' => "mobile (07 prefix heuristic)",
            '1' | '2' | '3' => "geographic landline (prefix heuristic)",
            '8' => "freephone / business (prefix heuristic)",
            _ => "unknown (prefix heuristic)",
        },
        "DE" | "AT" | "CH" => match national.get(0..2) {
            Some("15") | Some("16") | Some("17") => "mobile (prefix heuristic)",
            _ => "landline or service (prefix heuristic)",
        },
        "FR" | "BE" | "NL" | "ES" | "IT" | "SE" | "PL" | "IE" | "PT" => match first {
            '6' | '7' => "mobile (prefix heuristic)",
            _ => "landline (prefix heuristic)",
        },
        "IN" | "PK" | "BD" | "LK" => match first {
            '6'..='9' => "mobile (prefix heuristic)",
            _ => "landline (prefix heuristic)",
        },
        "ID" => match first {
            '8' => "mobile (prefix heuristic)",
            _ => "landline (prefix heuristic)",
        },
        "BR" | "MX" => match first {
            '9' => "mobile (prefix heuristic)",
            _ => "landline (prefix heuristic)",
        },
        _ => "not inferred (no prefix rule for this region)",
    }
}

#[async_trait]
impl Module for PhoneIntel {
    fn meta(&self) -> &'static ModuleMeta {
        &PHONE_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let raw = params.str("number")?;
        let region = params.opt("region").unwrap_or("US");
        let mut out = ModuleOutput::new();

        let parsed = match parse_phone(raw, region) {
            Ok(parsed) => parsed,
            Err(reason) => {
                out.push(Finding::high("parse", reason.clone()));
                return Ok(out.with_data(json!({"valid": false, "reason": reason})));
            }
        };

        out.push(Finding::ok("e.164", parsed.international.clone()));
        out.push(Finding::info(
            "country",
            format!(
                "{} ({} +{})",
                parsed.country.name, parsed.country.iso, parsed.country.code
            ),
        ));
        out.push(Finding::info("national", parsed.national.clone()));
        out.push(Finding::info(
            "national digits",
            format!("{} digits", parsed.national_digits.len()),
        ));
        out.push(Finding::info(
            "line type",
            line_type(parsed.country, &parsed.national_digits),
        ));
        out.note("line type is a prefix heuristic, not a carrier or HLR lookup");

        Ok(out.with_data(json!({
            "valid": true,
            "e164": parsed.international,
            "national": parsed.national,
            "country": parsed.country.iso,
            "dial_code": parsed.country.code,
            "line_type": line_type(parsed.country, &parsed.national_digits),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_address_scope() {
        assert_eq!(scope_of("127.0.0.1".parse().unwrap()), "loopback");
        assert_eq!(scope_of("10.1.2.3".parse().unwrap()), "private (RFC 1918)");
        assert_eq!(
            scope_of("100.64.0.1".parse().unwrap()),
            "carrier-grade NAT (100.64/10)"
        );
        assert_eq!(
            scope_of("192.0.2.5".parse().unwrap()),
            "documentation (TEST-NET-1)"
        );
        assert_eq!(scope_of("8.8.8.8".parse().unwrap()), "globally routable");
        assert_eq!(
            scope_of("fe80::1".parse().unwrap()),
            "link-local (fe80::/10)"
        );
        assert_eq!(
            scope_of("fd00::1".parse().unwrap()),
            "unique local (fc00::/7)"
        );
    }

    #[test]
    fn validates_email_syntax() {
        assert!(validate_email("user@example.com").is_ok());
        assert!(validate_email("first.last+tag@sub.example.co.uk").is_ok());
        assert!(validate_email("no-at-sign.example.com").is_err());
        assert!(validate_email("user@localhost").is_err());
        assert!(validate_email("user@@example.com").is_err());
        assert!(validate_email(".user@example.com").is_err());
        assert!(validate_email("user@-example.com").is_err());
        assert!(validate_email("user@exa mple.com").is_err());
        assert!(validate_email(&format!("{}@example.com", "a".repeat(65))).is_err());
    }

    #[test]
    fn parses_international_numbers() {
        let phone = parse_phone("+1 (415) 555-2671", "US").unwrap();
        assert_eq!(phone.international, "+14155552671");
        assert_eq!(phone.country.iso, "US");

        let phone = parse_phone("+44 20 7946 0958", "GB").unwrap();
        assert_eq!(phone.international, "+442079460958");
        assert_eq!(phone.national, "020 7946 0958");
        assert_eq!(phone.country.iso, "GB");

        let phone = parse_phone("0044 20 7946 0958", "GB").unwrap();
        assert_eq!(phone.international, "+442079460958");
    }

    #[test]
    fn longest_country_code_wins() {
        let (country, length) = country_by_code("971501234567").unwrap();
        assert_eq!(country.iso, "AE");
        assert_eq!(length, 3);

        let (country, length) = country_by_code("14155552671").unwrap();
        assert_eq!(country.iso, "US");
        assert_eq!(length, 1);
    }

    #[test]
    fn rejects_impossible_lengths() {
        assert!(parse_phone("+44 123", "GB").is_err());
        assert!(parse_phone("nonsense", "GB").is_err());
        assert!(parse_phone("+999 1234567890", "GB").is_err());
        let phone = parse_phone("4155552671", "US").unwrap();
        assert_eq!(phone.international, "+14155552671");
        assert_eq!(phone.national, "(415) 555-2671");
    }

    #[test]
    fn line_type_uses_prefixes_per_region() {
        let gb = country_by_iso("GB").unwrap();
        assert!(line_type(gb, "7911123456").starts_with("mobile"));
        let us = country_by_iso("US").unwrap();
        assert!(line_type(us, "4155552671").contains("not inferred"));
    }

    #[test]
    fn avatar_hash_is_stable_md5() {
        assert_eq!(
            md5_hex("user@example.com"),
            "b58996c504c5638798eb6b511e6f49af"
        );
    }
}
