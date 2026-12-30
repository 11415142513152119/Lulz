//! Web security modules: HTTP security header audit and TLS certificate inspection.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::net::{http, tls};
use crate::utils::{fmt_duration, truncate};

static HEADER_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "url",
        label: "URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help:
            "Page to audit; GET requests are scoped per redirect hop (up to the configured limit).",
    },
    ParamSpec {
        key: "path",
        label: "Request path",
        kind: ParamKind::Text,
        default: "",
        help: "Optional override such as /login (must start with /).",
    },
];

static HEADER_META: ModuleMeta = ModuleMeta {
    id: "web.headers",
    name: "HTTP header audit",
    category: Category::WebSecurity,
    summary: "Follows up to five authorized redirects and grades transport, CSP semantics, framing, sniffing and cookies.",
    params: &HEADER_PARAMS,
};

static TLS_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "host",
        label: "Host",
        kind: ParamKind::Text,
        default: "example.com",
        help: "Hostname whose certificate chain is inspected.",
    },
    ParamSpec {
        key: "port",
        label: "Port",
        kind: ParamKind::Number,
        default: "443",
        help: "TCP port serving TLS.",
    },
];

static TLS_META: ModuleMeta = ModuleMeta {
    id: "web.tls",
    name: "TLS inspection",
    category: Category::WebSecurity,
    summary: "Negotiates TLS and reports protocol, cipher suite, chain validity and fingerprints.",
    params: &TLS_PARAMS,
};

struct HeaderCheck {
    name: &'static str,
    hint: &'static str,
    only_tls: bool,
}

const CHECKS: [HeaderCheck; 7] = [
    HeaderCheck {
        name: "strict-transport-security",
        hint: "HSTS missing; transport downgrade protection is not advertised",
        only_tls: true,
    },
    HeaderCheck {
        name: "content-security-policy",
        hint: "CSP missing; script and resource origins are unrestricted",
        only_tls: false,
    },
    HeaderCheck {
        name: "x-content-type-options",
        hint: "nosniff missing; MIME sniffing is permitted",
        only_tls: false,
    },
    HeaderCheck {
        name: "x-frame-options",
        hint: "framing not restricted by X-Frame-Options or CSP frame-ancestors",
        only_tls: false,
    },
    HeaderCheck {
        name: "referrer-policy",
        hint: "Referrer-Policy missing; referrer leakage is possible",
        only_tls: false,
    },
    HeaderCheck {
        name: "permissions-policy",
        hint: "Permissions-Policy missing; browser features are not restricted",
        only_tls: false,
    },
    HeaderCheck {
        name: "cross-origin-opener-policy",
        hint: "COOP missing; cross-origin isolation is not requested",
        only_tls: false,
    },
];

struct CspAnalysis {
    issues: Vec<String>,
    frame_ancestors: bool,
}

fn analyze_csp(policy: &str) -> CspAnalysis {
    let mut directives: BTreeMap<String, String> = BTreeMap::new();
    for part in policy.split(';') {
        let mut words = part.split_whitespace();
        if let Some(name) = words.next() {
            directives.insert(
                name.to_ascii_lowercase(),
                words.collect::<Vec<_>>().join(" "),
            );
        }
    }
    let mut issues = Vec::new();
    let script = directives
        .get("script-src")
        .or_else(|| directives.get("default-src"))
        .map(String::as_str)
        .unwrap_or("");
    if script.is_empty() {
        issues.push("script-src has no default-src fallback".to_string());
    } else {
        let lower = script.to_ascii_lowercase();
        if lower
            .split_whitespace()
            .any(|token| token == "'unsafe-inline'")
        {
            issues.push("script-src permits 'unsafe-inline'".to_string());
        }
        if lower
            .split_whitespace()
            .any(|token| token == "'unsafe-eval'")
        {
            issues.push("script-src permits 'unsafe-eval'".to_string());
        }
        if lower
            .split_whitespace()
            .any(|token| token == "*" || token == "data:")
        {
            issues.push("script-src permits wildcard or data: sources".to_string());
        }
    }
    let object = directives
        .get("object-src")
        .or_else(|| directives.get("default-src"))
        .map(String::as_str)
        .unwrap_or("");
    if object.is_empty() {
        issues.push("object-src has no 'none' restriction".to_string());
    } else if !object
        .to_ascii_lowercase()
        .split_whitespace()
        .any(|token| token == "'none'")
    {
        issues.push("object-src permits plugin content".to_string());
    }
    if !directives.contains_key("base-uri") {
        issues.push("base-uri is not restricted".to_string());
    }
    CspAnalysis {
        issues,
        frame_ancestors: directives.contains_key("frame-ancestors"),
    }
}

pub struct HeaderAudit;

#[async_trait]
impl Module for HeaderAudit {
    fn meta(&self) -> &'static ModuleMeta {
        &HEADER_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let config = ctx.config();
        let url = params
            .opt("url")
            .unwrap_or("https://example.com")
            .to_string();
        let path = params.opt("path").map(str::to_string);
        let timeout = Duration::from_millis(config.connect_timeout_ms.clamp(1000, 15_000));
        let max_redirects = config.max_redirects.min(5);
        let mut out = ModuleOutput::new();
        let original_url = url.clone();
        let mut current_url = url;
        let mut current_path = path;
        let mut redirects: Vec<serde_json::Value> = Vec::new();
        let mut block_reason: Option<String> = None;
        let mut response = None;

        for hop in 0..=max_redirects {
            ctx.check()?;
            let auth = match ctx.authorize(&current_url) {
                Ok(auth) => auth,
                Err(err) if hop == 0 => return Err(err),
                Err(err) => {
                    out.push(Finding::warn(
                        "redirect blocked",
                        format!("{} · {}", current_url, err.brief()),
                    ));
                    block_reason = Some(err.brief());
                    break;
                }
            };
            let addresses = auth.addresses.clone();
            ctx.info(format!("requesting {current_url}"));
            let target = current_url.clone();
            let redirect_path = current_path.clone();
            let next_response = tokio::task::spawn_blocking(move || {
                http::request_pinned(&target, redirect_path.as_deref(), timeout, Some(&addresses))
            })
            .await
            .map_err(|err| Error::other(format!("http task failed: {err}")))??;

            let status = next_response.status;
            let location = next_response.header("location").map(str::to_string);
            let requested = next_response.requested_url.clone();
            response = Some(next_response);
            if !(300..400).contains(&status) {
                break;
            }
            let Some(location) = location else {
                break;
            };
            if hop == max_redirects {
                out.push(Finding::warn(
                    "redirects",
                    format!("hop limit ({max_redirects}) reached at {requested}"),
                ));
                break;
            }
            let Some(next) = http::resolve_redirect(&requested, &location) else {
                out.push(Finding::warn(
                    "redirect",
                    format!("could not resolve Location from {requested}"),
                ));
                break;
            };
            if next == requested {
                break;
            }
            if requested.starts_with("https://") && next.starts_with("http://") {
                out.push(Finding::high(
                    "redirect downgrade",
                    format!("{requested} redirects to plaintext {next}; not followed"),
                ));
                break;
            }
            redirects.push(json!({
                "from": requested,
                "status": status,
                "location": crate::utils::truncate(&location, 200),
                "to": next,
            }));
            ctx.info(format!("redirect {status} -> {next}"));
            current_url = next;
            current_path = None;
        }

        let response = response.ok_or_else(|| Error::other("no HTTP response was produced"))?;
        if response.requested_url != original_url {
            out.push(Finding::info("final url", response.requested_url.clone()));
        }
        let tls_enabled = response.tls.is_some();
        out.push(Finding::info("url", response.requested_url.clone()));
        out.push(Finding::info(
            "response",
            format!(
                "{} {} {} in {}",
                response.version,
                response.status,
                response.reason,
                fmt_duration(response.elapsed)
            ),
        ));
        out.push(Finding::info(
            "transport",
            if tls_enabled {
                "TLS negotiated"
            } else {
                "plaintext HTTP"
            },
        ));
        out.push(Finding::info(
            "server",
            response.header("server").unwrap_or("not disclosed"),
        ));
        if let Some(powered) = response.header("x-powered-by") {
            out.push(Finding::warn("x-powered-by", truncate(powered, 90)));
        }

        let csp_policies = response.headers_named("content-security-policy");
        let csp = csp_policies.first().copied();
        let csp_analysis = csp.map(analyze_csp);
        let csp_issues: Vec<String> = csp_analysis
            .as_ref()
            .map(|analysis| analysis.issues.clone())
            .unwrap_or_default();
        let frame_protected = response.header("x-frame-options").is_some()
            || csp_analysis
                .as_ref()
                .map(|analysis| analysis.frame_ancestors)
                .unwrap_or(false);

        let mut applicable = 0usize;
        let mut passed = 0usize;
        let mut missing: Vec<&'static str> = Vec::new();

        for check in CHECKS.iter() {
            if check.only_tls && !tls_enabled {
                continue;
            }
            applicable += 1;
            if check.name == "x-frame-options" {
                if frame_protected {
                    passed += 1;
                    out.push(Finding::ok(
                        "frame protection",
                        response
                            .header("x-frame-options")
                            .map(|value| truncate(value, 80))
                            .unwrap_or_else(|| "CSP frame-ancestors".to_string()),
                    ));
                } else {
                    missing.push("x-frame-options / frame-ancestors");
                    out.push(Finding::warn("frame protection", check.hint));
                }
                continue;
            }
            if check.name == "content-security-policy" {
                match csp_analysis.as_ref() {
                    Some(analysis) if analysis.issues.is_empty() => {
                        passed += 1;
                        out.push(Finding::ok(
                            check.name,
                            truncate(csp.unwrap_or("present"), 140),
                        ));
                    }
                    Some(analysis) => {
                        missing.push("CSP directive hygiene");
                        for issue in analysis.issues.iter() {
                            out.push(Finding::warn("CSP directive", issue.clone()));
                        }
                    }
                    None => {
                        missing.push(check.name);
                        out.push(Finding::warn(check.name, check.hint));
                    }
                }
                continue;
            }
            match response.header(check.name) {
                Some(value) => {
                    passed += 1;
                    out.push(Finding::ok(check.name, truncate(value, 120)));
                }
                None => {
                    missing.push(check.name);
                    out.push(Finding::warn(check.name, check.hint));
                }
            }
        }

        let score = if applicable == 0 {
            0.0
        } else {
            passed as f32 / applicable as f32
        };
        let grade = if score >= 0.99 {
            "A"
        } else if score >= 0.85 {
            "B"
        } else if score >= 0.6 {
            "C"
        } else if score >= 0.4 {
            "D"
        } else {
            "F"
        };
        out.push(Finding::info(
            "grade",
            format!("{grade} ({passed}/{applicable} applicable headers)"),
        ));

        if let Some(origin) = response.header("access-control-allow-origin") {
            if origin.trim() == "*" {
                out.push(Finding::warn(
                    "CORS",
                    "Access-Control-Allow-Origin is wildcard",
                ));
            }
        }

        let mut cookie_rows = Vec::new();
        for cookie in response.headers_named("set-cookie").iter().take(12) {
            let lower = cookie.to_ascii_lowercase();
            let name = cookie
                .split('=')
                .next()
                .unwrap_or("cookie")
                .trim()
                .to_string();
            let secure = lower.contains("secure");
            let http_only = lower.contains("httponly");
            let same_site = lower.contains("samesite");
            if tls_enabled && !secure {
                out.push(Finding::warn(
                    format!("cookie {name}"),
                    "set without the Secure attribute over TLS",
                ));
            }
            if !http_only {
                out.push(Finding::warn(
                    format!("cookie {name}"),
                    "set without HttpOnly; readable from scripts",
                ));
            }
            if !same_site {
                out.push(Finding::info(
                    format!("cookie {name}"),
                    "no SameSite attribute",
                ));
            }
            cookie_rows.push(json!({
                "name": name,
                "secure": secure,
                "http_only": http_only,
                "same_site": same_site,
            }));
        }

        if !redirects.is_empty() {
            out.push(Finding::info(
                "redirects",
                format!("{} hop(s) followed within scope", redirects.len()),
            ));
        }
        if let Some(reason) = block_reason.as_ref() {
            out.note(format!("redirect chain stopped: {reason}"));
        }

        let body_note = if response.body_preview.is_empty() {
            "empty body".to_string()
        } else {
            format!("{} bytes captured", response.body_preview.len())
        };
        out.note(format!(
            "{body_note}; redirects follow only authorized targets (max {max_redirects}); authentication is never attempted"
        ));

        let headers: Vec<serde_json::Value> = response
            .headers
            .iter()
            .map(|(name, value)| json!({"name": name, "value": truncate(value, 300)}))
            .collect();
        let tls_summary = response.tls.as_ref().map(|summary| {
            json!({
                "protocol": summary.protocol,
                "cipher": summary.cipher,
                "certificates": summary.chain.len(),
                "trusted": summary.trusted,
                "trust_error": summary.trust_error,
                "ocsp_stapled": summary.ocsp_stapled,
                "ocsp_status": summary.ocsp_status,
            })
        });

        Ok(out.with_data(json!({
            "url": response.requested_url,
        "requested_url": original_url,
            "status": response.status,
            "reason": response.reason,
            "version": response.version,
            "grade": grade,
            "passed": passed,
            "applicable": applicable,
            "missing": missing,
            "redirects": redirects,
            "redirect_blocked": block_reason,
            "csp_issues": csp_issues,
            "headers": headers,
            "cookies": cookie_rows,
            "tls": tls_summary,
        })))
    }
}

pub struct TlsInspect;

#[async_trait]
impl Module for TlsInspect {
    fn meta(&self) -> &'static ModuleMeta {
        &TLS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let config = ctx.config();
        let host = params.opt("host").unwrap_or("example.com").to_string();
        let port: u16 = params
            .opt("port")
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| Error::bad("port", format!("`{value}` is not a port")))
            })
            .transpose()?
            .unwrap_or(443);
        let timeout = Duration::from_millis(config.connect_timeout_ms.clamp(1000, 15_000));
        let auth = ctx.authorize(&host)?;
        let addresses = auth.addresses.clone();

        ctx.info(format!("inspecting TLS on {host}:{port}"));
        let summary = tokio::task::spawn_blocking(move || {
            tls::inspect_host_pinned(&host, port, &addresses, timeout)
        })
        .await
        .map_err(|err| Error::other(format!("tls task failed: {err}")))??;

        let mut out = ModuleOutput::new();
        out.push(Finding::info("host", format!("{}:{port}", summary.host)));
        out.push(Finding::info("protocol", summary.protocol.clone()));
        out.push(Finding::info("cipher suite", summary.cipher.clone()));
        out.push(Finding::info(
            "chain",
            format!("{} certificate(s)", summary.chain.len()),
        ));
        if summary.trusted {
            out.push(Finding::ok(
                "trust path",
                "verified against bundled Mozilla roots",
            ));
        } else {
            out.push(Finding::high(
                "trust path",
                summary
                    .trust_error
                    .as_deref()
                    .unwrap_or("certificate chain did not verify"),
            ));
        }
        if summary.ocsp_stapled {
            out.push(Finding::info("OCSP stapling", summary.ocsp_status.clone()));
        } else {
            out.push(Finding::info(
                "OCSP stapling",
                "server did not staple a response; online OCSP is not fetched",
            ));
        }

        for (index, cert) in summary.chain.iter().enumerate() {
            let role = if index == 0 { "leaf" } else { "intermediate" };
            out.push(Finding::info(
                format!("{role} subject"),
                truncate(&cert.subject, 160),
            ));
            out.push(Finding::info(
                format!("{role} issuer"),
                truncate(&cert.issuer, 160),
            ));
            out.push(Finding::info(
                format!("{role} validity"),
                format!("{} → {}", cert.not_before, cert.not_after),
            ));
            if cert.days_remaining < 0 {
                out.push(Finding::high(
                    format!("{role} expiry"),
                    format!("expired {} days ago", cert.days_remaining.abs()),
                ));
            } else if cert.days_remaining < 30 {
                out.push(Finding::warn(
                    format!("{role} expiry"),
                    format!("expires in {} days", cert.days_remaining),
                ));
            } else {
                out.push(Finding::ok(
                    format!("{role} expiry"),
                    format!("{} days remaining", cert.days_remaining),
                ));
            }
            if cert.self_signed {
                out.push(Finding::high(
                    format!("{role} trust"),
                    "self-signed certificate",
                ));
            }
            out.push(Finding::info(
                format!("{role} signature"),
                cert.signature_algorithm.clone(),
            ));
            out.push(Finding::info(format!("{role} sha256"), cert.sha256.clone()));
            if !cert.ocsp_urls.is_empty() {
                out.push(Finding::info(
                    format!("{role} OCSP URI"),
                    truncate(&cert.ocsp_urls.join(", "), 240),
                ));
            }
            if !cert.crl_urls.is_empty() {
                out.push(Finding::info(
                    format!("{role} CRL URI"),
                    truncate(&cert.crl_urls.join(", "), 240),
                ));
            }
            if !cert.sans.is_empty() {
                out.push(Finding::info(
                    format!("{role} SAN"),
                    truncate(&cert.sans.join(", "), 200),
                ));
            }
        }

        out.note("inspection only: untrusted chains are reported but never used for authenticated transport; revocation is limited to stapled OCSP presence/status and advertised OCSP/CRL URLs (no online fetch)");
        let chain: Vec<serde_json::Value> = summary
            .chain
            .iter()
            .map(|cert| {
                json!({
                    "subject": cert.subject,
                    "issuer": cert.issuer,
                    "not_before": cert.not_before,
                    "not_after": cert.not_after,
                    "days_remaining": cert.days_remaining,
                    "serial": cert.serial,
                    "signature_algorithm": cert.signature_algorithm,
                    "sans": cert.sans,
                    "sha256": cert.sha256,
                    "self_signed": cert.self_signed,
                "ocsp_urls": cert.ocsp_urls,
                "crl_urls": cert.crl_urls,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "host": summary.host,
            "port": port,
            "protocol": summary.protocol,
            "cipher": summary.cipher,
            "chain": chain,
        })))
    }
}

static INDICATOR_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "url",
        label: "URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help: "Authorized origin to assess; no exploit or validation request is made.",
    },
    ParamSpec {
        key: "path",
        label: "Path",
        kind: ParamKind::Text,
        default: "/",
        help: "Path requested for headers and TLS context.",
    },
];

static INDICATOR_META: ModuleMeta = ModuleMeta {
    id: "web.indicators",
    name: "Vulnerability indicators",
    category: Category::WebSecurity,
    summary: "Correlates transport and header observations into conservative, evidence-based indicators. It never confirms, validates or exploits a vulnerability.",
    params: &INDICATOR_PARAMS,
};

pub struct VulnerabilityIndicators;

#[async_trait]
impl Module for VulnerabilityIndicators {
    fn meta(&self) -> &'static ModuleMeta {
        &INDICATOR_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let url = params.str("url")?.to_string();
        let path = params.str("path")?.to_string();
        let secure = url.to_ascii_lowercase().starts_with("https://");
        if !secure && !url.to_ascii_lowercase().starts_with("http://") {
            return Err(Error::bad("url", "expected an http:// or https:// URL"));
        }
        let target_params = Params::new()
            .with("url", url.clone())
            .with("path", path.clone());
        let headers = HeaderAudit.run(ctx, &target_params).await?;
        let tls = if secure {
            let Some((host, port, _)) = split_host_port(&url) else {
                return Err(Error::bad("url", "could not parse the origin"));
            };
            let tls_params = Params::new()
                .with("host", host)
                .with("port", port.to_string());
            Some(TlsInspect.run(ctx, &tls_params).await?)
        } else {
            None
        };

        let mut indicators: Vec<serde_json::Value> = Vec::new();
        if !secure {
            indicators.push(json!({
                "source": "transport",
                "severity": "high",
                "label": "cleartext HTTP endpoint",
                "value": "the requested URL uses http://; credentials and content can traverse the network unencrypted",
                "confidence": "observed",
            }));
        }
        fn collect(source: &str, output: &ModuleOutput, target: &mut Vec<serde_json::Value>) {
            for finding in output.findings.iter() {
                if matches!(
                    finding.severity,
                    crate::modules::Severity::Warn | crate::modules::Severity::High
                ) {
                    target.push(json!({
                        "source": source,
                        "severity": if finding.severity == crate::modules::Severity::High { "high" } else { "warn" },
                        "label": finding.label,
                        "value": finding.value,
                        "confidence": "observed configuration",
                    }));
                }
            }
        }
        collect("headers", &headers, &mut indicators);
        if let Some(output) = tls.as_ref() {
            collect("tls", output, &mut indicators);
        }
        if indicators.len() > 80 {
            indicators.truncate(80);
        }
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "assessment",
            format!("{url}{path} · {} indicator(s)", indicators.len()),
        ));
        if indicators.is_empty() {
            out.push(Finding::ok(
                "indicators",
                "the bounded header and TLS checks reported no warning-level observation",
            ));
        } else {
            for indicator in indicators.iter() {
                let label = indicator
                    .get("label")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("indicator");
                let value = indicator
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let source = indicator
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("observation");
                out.push(Finding::warn(
                    format!("{source}: {label}"),
                    format!("{value} · indicator only, not a confirmed vulnerability"),
                ));
            }
        }
        out.note("derived from the same scope-authorized header and TLS modules; no exploit, CVE probe or credential is used.");
        Ok(out.with_data(json!({
            "url": url,
            "path": path,
            "secure_transport": secure,
            "indicator_count": indicators.len(),
            "indicators": indicators,
            "confirmed_vulnerabilities": 0,
        })))
    }
}

static REPORT_PARAMS: [ParamSpec; 4] = [
    ParamSpec {
        key: "url",
        label: "URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help: "Authorized origin used by every section of the composite report.",
    },
    ParamSpec {
        key: "path",
        label: "Path",
        kind: ParamKind::Text,
        default: "/",
        help: "Path requested for the fingerprint and header sections.",
    },
    ParamSpec {
        key: "discovery",
        label: "Run content discovery",
        kind: ParamKind::Bool,
        default: "false",
        help: "Also run the bounded structural-path list; each path is scope-checked.",
    },
    ParamSpec {
        key: "max",
        label: "Findings",
        kind: ParamKind::Number,
        default: "160",
        help: "Maximum merged findings (20-300).",
    },
];

static REPORT_META: ModuleMeta = ModuleMeta {
    id: "web.site_report",
    name: "Composite site report",
    category: Category::WebSecurity,
    summary: "Correlates fingerprint, header, TLS, published-document and same-origin link sections into one evidence-based site report. Indicators are observations, not confirmed vulnerabilities.",
    params: &REPORT_PARAMS,
};

pub struct CompositeSiteReport;

fn split_host_port(url: &str) -> Option<(String, u16, bool)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let secure = scheme.eq_ignore_ascii_case("https");
    if !secure && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(if secure { 443 } else { 80 });
        return Some((host.to_string(), port, secure));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => {
            Some((host.to_string(), port.parse().ok()?, secure))
        }
        _ => Some((authority.to_string(), if secure { 443 } else { 80 }, secure)),
    }
}

#[async_trait]
impl Module for CompositeSiteReport {
    fn meta(&self) -> &'static ModuleMeta {
        &REPORT_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let url = params.str("url")?.to_string();
        let path = params.str("path")?.to_string();
        let run_discovery = params.bool_or("discovery", false);
        let limit = params.u64_or("max", 160).clamp(20, 300) as usize;
        let Some((host, port, secure)) = split_host_port(&url) else {
            return Err(Error::bad("url", "expected an http:// or https:// URL"));
        };
        let target_params = Params::new()
            .with("url", url.clone())
            .with("path", path.clone())
            .with("max", "80");

        let fingerprint = crate::modules::surface::TechFingerprint
            .run(ctx, &target_params)
            .await;
        let headers = HeaderAudit.run(ctx, &target_params).await;
        let documents = crate::modules::surface::SiteAudit
            .run(ctx, &target_params)
            .await;
        let links = crate::modules::discovery::SameOriginLinks
            .run(ctx, &target_params)
            .await;
        let tls = if secure {
            let tls_params = Params::new()
                .with("host", host)
                .with("port", port.to_string());
            Some(TlsInspect.run(ctx, &tls_params).await)
        } else {
            None
        };
        let discovery = if run_discovery {
            let discovery_params = Params::new().with("url", url.clone()).with("max", "12");
            Some(
                crate::modules::discovery::BoundedDiscovery
                    .run(ctx, &discovery_params)
                    .await,
            )
        } else {
            None
        };

        let mut out = ModuleOutput::new();
        let mut sections: Vec<(&str, ModuleOutput)> = Vec::new();
        match fingerprint {
            Ok(child) => sections.push(("fingerprint", child)),
            Err(err) => out.push(Finding::warn("fingerprint", err.brief())),
        }
        match headers {
            Ok(child) => sections.push(("headers", child)),
            Err(err) => out.push(Finding::warn("headers", err.brief())),
        }
        match documents {
            Ok(child) => sections.push(("documents", child)),
            Err(err) => out.push(Finding::warn("documents", err.brief())),
        }
        match links {
            Ok(child) => sections.push(("links", child)),
            Err(err) => out.push(Finding::warn("links", err.brief())),
        }
        if let Some(result) = tls {
            match result {
                Ok(child) => sections.push(("tls", child)),
                Err(err) => out.push(Finding::warn("tls", err.brief())),
            }
        }
        if let Some(result) = discovery {
            match result {
                Ok(child) => sections.push(("discovery", child)),
                Err(err) => out.push(Finding::warn("discovery", err.brief())),
            }
        }
        if sections.is_empty() {
            return Err(Error::Net(format!("no section could inspect {url}")));
        }

        let mut indicators = Vec::new();
        for (name, child) in sections.iter() {
            for finding in child.findings.iter() {
                if matches!(
                    finding.severity,
                    crate::modules::Severity::Warn | crate::modules::Severity::High
                ) {
                    indicators.push(json!({
                        "section": name,
                        "label": finding.label,
                        "value": finding.value,
                    }));
                }
            }
        }
        out.push(Finding::info(
            "site report",
            format!("{url}{path} · {} section(s)", sections.len()),
        ));
        let mut emitted = 0usize;
        for (name, child) in sections.iter() {
            out.push(Finding::info(
                format!("section {name}"),
                format!("{} finding(s)", child.findings.len()),
            ));
            for finding in child.findings.iter() {
                if emitted >= limit {
                    break;
                }
                emitted += 1;
                out.push(Finding::new(
                    finding.severity,
                    format!("{name}: {}", finding.label),
                    finding.value.clone(),
                ));
            }
        }
        if indicators.is_empty() {
            out.push(Finding::ok(
                "indicators",
                "no warning-level indicator was reported by any section",
            ));
        } else {
            out.push(Finding::warn(
                "indicators",
                format!(
                    "{} warning-level observation(s); these are indicators, not confirmed vulnerabilities",
                    indicators.len()
                ),
            ));
        }
        for (name, child) in sections.iter() {
            for note in child.notes.iter() {
                out.note(format!("{name}: {note}"));
            }
        }
        out.note("composite mode reuses the same scope-authorized section modules; it adds correlation, not exploitation.");
        let section_data: serde_json::Map<String, serde_json::Value> = sections
            .iter()
            .map(|(name, child)| ((*name).to_string(), child.data.clone()))
            .collect();
        Ok(out.with_data(json!({
            "url": url,
            "path": path,
            "sections": section_data,
            "indicator_count": indicators.len(),
            "indicators": indicators,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_weak_csp_directives() {
        let weak =
            analyze_csp("default-src *; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
        assert!(weak.frame_ancestors);
        assert!(weak
            .issues
            .iter()
            .any(|issue| issue.contains("unsafe-inline")));
        assert!(weak.issues.iter().any(|issue| issue.contains("object-src")));
        assert!(weak.issues.iter().any(|issue| issue.contains("base-uri")));
    }

    #[test]
    fn accepts_strict_csp() {
        let strict = analyze_csp(
            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        );
        assert!(strict.frame_ancestors);
        assert!(strict.issues.is_empty());
    }

    #[test]
    fn splits_report_urls() {
        assert_eq!(
            split_host_port("https://example.com/a?b").unwrap(),
            ("example.com".to_string(), 443, true)
        );
        assert_eq!(
            split_host_port("http://127.0.0.1:8080").unwrap(),
            ("127.0.0.1".to_string(), 8080, false)
        );
        assert_eq!(
            split_host_port("https://[::1]:8443/").unwrap(),
            ("::1".to_string(), 8443, true)
        );
        assert!(split_host_port("ftp://example.com").is_none());
        assert!(split_host_port("example.com").is_none());
    }
}
