//! Web surface modules: technology fingerprinting and a first-contact site
//! audit. Both read pages you are authorized for; neither fuzzes, brute-forces,
//! injects or crawls off-site.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::core::scope::Authorization;
use crate::core::{Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::net::http::{self, HttpResponse};

fn timeout_of(ctx: &ModuleContext) -> Duration {
    Duration::from_millis(ctx.config().connect_timeout_ms.clamp(250, 10_000))
}

fn authorize(ctx: &ModuleContext, url: &str) -> Result<Authorization> {
    ctx.authorize(url)
}

fn fetch(ctx: &ModuleContext, url: &str) -> Result<HttpResponse> {
    let auth = authorize(ctx, url)?;
    ctx.check()?;
    http::request_pinned(url, None, timeout_of(ctx), Some(&auth.addresses))
}

// ---------------------------------------------------------------------------
// web.fingerprint
// ---------------------------------------------------------------------------

static FINGERPRINT_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "url",
        label: "URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help: "Single GET request. The host must be in the authorized scope.",
    },
    ParamSpec {
        key: "path",
        label: "Path override",
        kind: ParamKind::Text,
        default: "/",
        help: "Request path; must start with `/`.",
    },
];

static FINGERPRINT_META: ModuleMeta = ModuleMeta {
    id: "web.fingerprint",
    name: "Technology fingerprint",
    category: Category::WebSecurity,
    summary: "Identifies the server stack, CDN, frameworks and security-header posture from one response.",
    params: &FINGERPRINT_PARAMS,
};

pub struct TechFingerprint;

#[derive(Clone, Copy)]
struct HeaderRule {
    header: &'static str,
    needle: &'static str,
    label: &'static str,
}

const HEADER_RULES: [HeaderRule; 20] = [
    HeaderRule {
        header: "server",
        needle: "nginx",
        label: "nginx",
    },
    HeaderRule {
        header: "server",
        needle: "apache",
        label: "Apache httpd",
    },
    HeaderRule {
        header: "server",
        needle: "iis",
        label: "Microsoft IIS",
    },
    HeaderRule {
        header: "server",
        needle: "caddy",
        label: "Caddy",
    },
    HeaderRule {
        header: "server",
        needle: "cloudflare",
        label: "Cloudflare",
    },
    HeaderRule {
        header: "server",
        needle: "openresty",
        label: "OpenResty",
    },
    HeaderRule {
        header: "server",
        needle: "litespeed",
        label: "LiteSpeed",
    },
    HeaderRule {
        header: "server",
        needle: "envoy",
        label: "Envoy proxy",
    },
    HeaderRule {
        header: "x-powered-by",
        needle: "php",
        label: "PHP",
    },
    HeaderRule {
        header: "x-powered-by",
        needle: "asp.net",
        label: "ASP.NET",
    },
    HeaderRule {
        header: "x-powered-by",
        needle: "express",
        label: "Express (Node)",
    },
    HeaderRule {
        header: "x-powered-by",
        needle: "next.js",
        label: "Next.js",
    },
    HeaderRule {
        header: "x-aspnet-version",
        needle: ".",
        label: "ASP.NET runtime",
    },
    HeaderRule {
        header: "x-generator",
        needle: "wordpress",
        label: "WordPress",
    },
    HeaderRule {
        header: "x-drupal-cache",
        needle: ".",
        label: "Drupal",
    },
    HeaderRule {
        header: "x-vercel-id",
        needle: ".",
        label: "Vercel",
    },
    HeaderRule {
        header: "x-amz-cf-id",
        needle: ".",
        label: "CloudFront",
    },
    HeaderRule {
        header: "x-served-by",
        needle: "cache-",
        label: "Fastly",
    },
    HeaderRule {
        header: "x-github-request-id",
        needle: ".",
        label: "GitHub Pages",
    },
    HeaderRule {
        header: "x-shopify-stage",
        needle: ".",
        label: "Shopify",
    },
];

const HTML_RULES: [(&str, &str); 14] = [
    ("wp-content/", "WordPress"),
    ("wp-includes/", "WordPress"),
    ("/_next/static/", "Next.js"),
    ("__NUXT__", "Nuxt"),
    ("data-reactroot", "React"),
    ("jquery", "jQuery"),
    ("bootstrap", "Bootstrap"),
    ("shopify", "Shopify"),
    ("cdn.shopify.com", "Shopify CDN"),
    ("googletagmanager", "Google Tag Manager"),
    ("google-analytics", "Google Analytics"),
    ("cloudflare", "Cloudflare"),
    ("drupal", "Drupal"),
    ("laravel", "Laravel"),
];

const SECURITY_HEADERS: [(&str, &str); 6] = [
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "frame options"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "referrer policy"),
    ("permissions-policy", "permissions policy"),
];

fn cookie_flags(value: &str) -> (bool, bool, &'static str) {
    let lower = value.to_ascii_lowercase();
    let secure = lower.contains("secure");
    let http_only = lower.contains("httponly");
    let same_site = if lower.contains("samesite=strict") {
        "strict"
    } else if lower.contains("samesite=lax") {
        "lax"
    } else if lower.contains("samesite=none") {
        "none"
    } else {
        "unset"
    };
    (secure, http_only, same_site)
}

fn html_markers(body: &str) -> Vec<&'static str> {
    let lower = body.to_ascii_lowercase();
    let mut found: Vec<&'static str> = HTML_RULES
        .iter()
        .filter(|(needle, _)| lower.contains(needle))
        .map(|(_, label)| *label)
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

#[async_trait]
impl Module for TechFingerprint {
    fn meta(&self) -> &'static ModuleMeta {
        &FINGERPRINT_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        let url = params.str("url")?;
        let path = params.opt("path").map(str::to_string);
        let auth = authorize(ctx, url)?;

        ctx.info(format!(
            "scope: {url} via {}{}",
            auth.rule,
            if auth.resolved { " (resolved)" } else { "" }
        ));
        ctx.info(format!("requesting {url}"));
        let response =
            http::request_pinned(url, path.as_deref(), timeout_of(ctx), Some(&auth.addresses))?;

        let mut out = ModuleOutput::new();
        let severity = |ok: bool| if ok { "PASS" } else { "WARN" };
        let _ = severity;

        out.push(Finding::info(
            "status",
            format!(
                "{} {} over {} in {:.0} ms",
                response.status,
                response.reason,
                if response.tls.is_some() {
                    "TLS"
                } else {
                    "plain HTTP"
                },
                response.elapsed.as_secs_f64() * 1000.0
            ),
        ));
        if !(200..400).contains(&response.status) {
            out.push(Finding::warn(
                "status",
                format!("server answered {}", response.status),
            ));
        }

        let mut stack: Vec<&'static str> = Vec::new();
        for rule in HEADER_RULES {
            if let Some(value) = response.header(rule.header) {
                if value.to_ascii_lowercase().contains(rule.needle) {
                    stack.push(rule.label);
                }
            }
        }
        for label in html_markers(&String::from_utf8_lossy(&response.body_preview)) {
            stack.push(label);
        }
        stack.sort_unstable();
        stack.dedup();
        if stack.is_empty() {
            out.push(Finding::warn(
                "stack",
                "no technology markers in the headers or the first 8 KiB of the body",
            ));
        }
        for label in stack.iter() {
            out.push(Finding::info("stack", *label));
        }

        if let Some(server) = response.header("server") {
            out.push(Finding::info("server", server.to_string()));
        }

        for (header, label) in SECURITY_HEADERS {
            match response.header(header) {
                Some(value) => out.push(Finding::ok(
                    label,
                    format!("present ({})", crate::utils::truncate(value, 90)),
                )),
                None => out.push(Finding::warn(label, "header missing")),
            }
        }

        let cookies = response.headers_named("set-cookie");
        for value in cookies.iter().take(4) {
            let (secure, http_only, same_site) = cookie_flags(value);
            let name = value.split('=').next().unwrap_or("cookie").trim();
            if secure && http_only && same_site != "unset" {
                out.push(Finding::ok(
                    "cookie",
                    format!("{name}: secure, httponly, samesite {same_site}"),
                ));
            } else {
                out.push(Finding::warn(
                    "cookie",
                    format!(
                        "{name}: secure {}, httponly {}, samesite {same_site}",
                        if secure { "yes" } else { "no" },
                        if http_only { "yes" } else { "no" }
                    ),
                ));
            }
        }
        if cookies.is_empty() {
            out.push(Finding::info(
                "cookie",
                "no Set-Cookie header on this response",
            ));
        }

        Ok(out.with_data(json!({
            "url": response.requested_url,
            "status": response.status,
            "tls": response.tls.is_some(),
            "stack": stack,
        })))
    }
}

// ---------------------------------------------------------------------------
// web.site_audit
// ---------------------------------------------------------------------------

static SITE_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "url",
        label: "Site URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help: "Base URL; robots.txt, sitemap.xml and security.txt are read from its origin.",
    },
    ParamSpec {
        key: "links",
        label: "List links",
        kind: ParamKind::Bool,
        default: "true",
        help: "Report same-origin links found on the landing page.",
    },
];

static SITE_META: ModuleMeta = ModuleMeta {
    id: "web.site_audit",
    name: "Site audit",
    category: Category::WebSecurity,
    summary: "Reads robots.txt, sitemap.xml, security.txt and the landing page to map what a site publishes.",
    params: &SITE_PARAMS,
};

pub struct SiteAudit;

fn origin_of(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

/// Splits `robots.txt` into disallow rules and sitemap references.
fn robots_rules(text: &str) -> (Vec<String>, Vec<String>) {
    let mut rules: Vec<String> = Vec::new();
    let mut sitemaps: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "disallow" | "allow" => {
                rules.push(format!("{} {}", key.trim().to_ascii_lowercase(), value))
            }
            "sitemap" => sitemaps.push(value.to_string()),
            _ => {}
        }
    }
    if rules.len() > 60 {
        rules.truncate(60);
    }
    (rules, sitemaps)
}

/// Extracts `<loc>` entries from a sitemap document.
fn sitemap_locations(text: &str, limit: usize) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<loc>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</loc>") else {
            break;
        };
        let location = after[..end].trim();
        if !location.is_empty() {
            found.push(location.to_string());
        }
        if found.len() >= limit {
            break;
        }
        rest = &after[end..];
    }
    found
}

/// Parses `security.txt` fields (`Contact`, `Expires`, `Policy`).
fn security_fields(text: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("contact")
            || key.eq_ignore_ascii_case("expires")
            || key.eq_ignore_ascii_case("policy")
            || key.eq_ignore_ascii_case("preferred-languages")
        {
            fields.push((key.to_ascii_lowercase(), value.trim().to_string()));
        }
        if fields.len() >= 8 {
            break;
        }
    }
    fields
}

/// Same-origin `href` targets, de-duplicated, limited to `limit`.
fn page_links(html: &str, origin: &str, limit: usize) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut links: Vec<String> = Vec::new();
    let mut cursor = 0usize;
    while let Some(found) = lower[cursor..].find("href=\"") {
        let start = cursor + found + 6;
        let Some(end) = html[start..].find('"') else {
            break;
        };
        let target = html[start..start + end].trim();
        cursor = start + end;
        if target.is_empty() || target.starts_with('#') || target.starts_with("mailto:") {
            continue;
        }
        let resolved = if target.starts_with("http") {
            target.to_string()
        } else if target.starts_with('/') {
            format!("{origin}{target}")
        } else if target.starts_with("//") {
            format!("{}:{target}", origin.split("://").next().unwrap_or("https"))
        } else {
            format!("{origin}/{target}")
        };
        if !resolved.starts_with(origin) {
            continue;
        }
        if !links.contains(&resolved) {
            links.push(resolved);
        }
        if links.len() >= limit {
            break;
        }
    }
    links
}

#[async_trait]
impl Module for SiteAudit {
    fn meta(&self) -> &'static ModuleMeta {
        &SITE_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        let url = params.str("url")?;
        let want_links = params.bool_or("links", true);
        authorize(ctx, url)?;
        let origin = origin_of(url)
            .ok_or_else(|| crate::core::Error::bad("url", "URL needs a scheme and a host"))?;

        let mut out = ModuleOutput::new();
        out.push(Finding::info("origin", origin.clone()));

        let landing = fetch(ctx, url)?;
        out.push(Finding::info(
            "landing",
            format!(
                "{} {} — {} bytes preview",
                landing.status,
                landing.reason,
                landing.body_preview.len()
            ),
        ));
        if landing.tls.is_none() && origin.starts_with("https") {
            out.push(Finding::warn(
                "tls",
                "origin is https but no TLS summary was recorded",
            ));
        }
        let policy = landing
            .header("content-security-policy")
            .map(|value| crate::utils::truncate(value, 80));
        match policy {
            Some(value) => out.push(Finding::ok("csp", value)),
            None => out.push(Finding::warn(
                "csp",
                "no Content-Security-Policy on the landing page",
            )),
        }

        let (disallow, sitemap_refs) = match fetch(ctx, &format!("{origin}/robots.txt")) {
            Ok(response) if response.status == 200 => {
                let text = String::from_utf8_lossy(&response.body_preview);
                let (rules, sitemaps) = robots_rules(&text);
                out.push(Finding::ok(
                    "robots.txt",
                    format!(
                        "{} rule(s), {} sitemap reference(s)",
                        rules.len(),
                        sitemaps.len()
                    ),
                ));
                for rule in rules.iter().take(8) {
                    out.push(Finding::info("disallow", rule.clone()));
                }
                (rules, sitemaps)
            }
            Ok(response) => {
                out.push(Finding::info(
                    "robots.txt",
                    format!("present but answered {}", response.status),
                ));
                (Vec::new(), Vec::new())
            }
            Err(err) => {
                out.push(Finding::info("robots.txt", err.brief()));
                (Vec::new(), Vec::new())
            }
        };

        let sitemap_url = sitemap_refs
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{origin}/sitemap.xml"));
        let mut sitemap_hosts: Vec<String> = Vec::new();
        let mut sitemap_count = 0usize;
        match fetch(ctx, &sitemap_url) {
            Ok(response) if response.status == 200 => {
                let text = String::from_utf8_lossy(&response.body_preview);
                let locations = sitemap_locations(&text, 20);
                sitemap_count = locations.len();
                for location in locations.iter() {
                    if let Some(host) = location
                        .split("://")
                        .nth(1)
                        .and_then(|rest| rest.split('/').next())
                    {
                        if !sitemap_hosts.iter().any(|known| known == host) {
                            sitemap_hosts.push(host.to_string());
                        }
                    }
                }
                if sitemap_count == 0 {
                    out.push(Finding::info(
                        "sitemap",
                        "document read but no <loc> entries in the preview",
                    ));
                } else {
                    out.push(Finding::ok(
                        "sitemap",
                        format!("{sitemap_count} location(s) in the first pages"),
                    ));
                }
            }
            Ok(response) => out.push(Finding::info(
                "sitemap",
                format!("answered {}", response.status),
            )),
            Err(err) => out.push(Finding::info("sitemap", err.brief())),
        }

        let mut contacts: Vec<String> = Vec::new();
        match fetch(ctx, &format!("{origin}/.well-known/security.txt")) {
            Ok(response) if response.status == 200 => {
                let text = String::from_utf8_lossy(&response.body_preview);
                let fields = security_fields(&text);
                for (key, value) in fields {
                    if key == "contact" {
                        contacts.push(value.clone());
                    }
                    out.push(Finding::ok("security.txt", format!("{key}: {value}")));
                }
                if contacts.is_empty() {
                    out.push(Finding::warn(
                        "security.txt",
                        "published but lists no contact",
                    ));
                }
            }
            Ok(_) | Err(_) => out.push(Finding::info(
                "security.txt",
                "not published at /.well-known/security.txt",
            )),
        }

        let mut links: Vec<String> = Vec::new();
        if want_links {
            links = page_links(&String::from_utf8_lossy(&landing.body_preview), &origin, 20);
            out.push(Finding::info(
                "same-origin links",
                format!("{} found on the landing page", links.len()),
            ));
        }

        Ok(out.with_data(json!({
            "origin": origin,
            "landing_status": landing.status,
            "robots_rules": disallow.len(),
            "sitemap_locations": sitemap_count,
            "sitemap_hosts": sitemap_hosts,
            "security_contacts": contacts,
            "links": links,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_origin() {
        assert_eq!(
            origin_of("https://example.com/a/b").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            origin_of("http://example.com:8080").as_deref(),
            Some("http://example.com:8080")
        );
        assert_eq!(origin_of("not a url"), None);
    }

    #[test]
    fn parses_robots_rules() {
        let text = "User-agent: *\nDisallow: /admin\nDisallow: /backup # old\nAllow: /public\nSitemap: https://example.com/sitemap.xml\n";
        let (rules, sitemaps) = robots_rules(text);
        assert_eq!(
            rules,
            vec!["disallow /admin", "disallow /backup", "allow /public"]
        );
        assert_eq!(sitemaps, vec!["https://example.com/sitemap.xml"]);
    }

    #[test]
    fn parses_sitemaps_and_security_txt() {
        let sitemap = "<urlset><url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url></urlset>";
        let locations = sitemap_locations(sitemap, 10);
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[1], "https://example.com/b");

        let security = "Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\nPolicy: https://example.com/policy\n";
        let fields = security_fields(security);
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].0, "contact");
    }

    #[test]
    fn resolves_same_origin_links_only() {
        let html = r##"<a href="/a">a</a><a href="https://example.com/b">b</a><a href="https://other.example/c">c</a><a href="#top">t</a>"##;
        let links = page_links(html, "https://example.com", 10);
        assert_eq!(
            links,
            vec![
                "https://example.com/a".to_string(),
                "https://example.com/b".to_string()
            ]
        );
    }

    #[test]
    fn reads_cookie_flags() {
        assert_eq!(
            cookie_flags("sid=abc; Secure; HttpOnly; SameSite=Strict"),
            (true, true, "strict")
        );
        assert_eq!(cookie_flags("sid=abc"), (false, false, "unset"));
    }

    #[test]
    fn detects_html_markers() {
        let markers = html_markers("<link href=\"/_next/static/x.css\"> wp-content/theme");
        assert!(markers.contains(&"Next.js"));
        assert!(markers.contains(&"WordPress"));
    }
}
