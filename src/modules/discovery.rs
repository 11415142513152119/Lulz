//! Authorized web surface mapping: same-origin link inventory and a bounded,
//! fixed-path content discovery pass. Neither module crawls off-site, guesses
//! credentials, submits forms or persists a response body.

use std::collections::BTreeSet;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::net::http;

const LINK_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "url",
        label: "URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help: "Authorized page whose same-origin links are inventoried.",
    },
    ParamSpec {
        key: "max",
        label: "Link limit",
        kind: ParamKind::Number,
        default: "80",
        help: "Maximum unique links to record (1-200).",
    },
];

const LINK_META: ModuleMeta = ModuleMeta {
    id: "web.links",
    name: "Same-origin link map",
    category: Category::WebSecurity,
    summary: "Extracts anchor, script, form and resource URLs from one page and keeps only links that stay on the authorized origin.",
    params: &LINK_PARAMS,
};

const DISCOVERY_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "url",
        label: "Base URL",
        kind: ParamKind::Text,
        default: "https://example.com",
        help: "Authorized origin; each candidate path is checked against scope before it is requested.",
    },
    ParamSpec {
        key: "max",
        label: "Path budget",
        kind: ParamKind::Number,
        default: "12",
        help: "Maximum fixed paths from the built-in list (1-32). No fuzzing.",
    },
];

const DISCOVERY_META: ModuleMeta = ModuleMeta {
    id: "web.discovery",
    name: "Bounded content discovery",
    category: Category::WebSecurity,
    summary: "Requests a small fixed set of common structural paths, one by one, and records status, length and redirects without capturing bodies.",
    params: &DISCOVERY_PARAMS,
};

const CANDIDATE_PATHS: [&str; 24] = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/login",
    "/admin",
    "/dashboard",
    "/api",
    "/api/v1",
    "/health",
    "/status",
    "/docs",
    "/swagger",
    "/openapi.json",
    "/graphql",
    "/static/",
    "/assets/",
    "/uploads/",
    "/wp-admin/",
    "/server-status",
    "/actuator",
    "/console",
    "/backup",
    "/.git/HEAD",
    "/crossdomain.xml",
];

fn timeout_of(ctx: &ModuleContext) -> Duration {
    Duration::from_millis(ctx.config().connect_timeout_ms.clamp(250, 10_000))
}

fn fetch(ctx: &ModuleContext, url: &str) -> Result<http::HttpResponse> {
    ctx.check()?;
    let auth = ctx.authorize(url)?;
    ctx.info(format!("requesting {url} · rule {}", auth.rule));
    http::request_pinned(url, None, timeout_of(ctx), Some(&auth.addresses))
}

/// Finds values of a named HTML attribute. The scanner is intentionally small:
/// it accepts quoted and unquoted values and ignores text that is not preceded
/// by whitespace or a tag delimiter.
fn attribute_values(html: &str, attribute: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let needle = format!("{}=", attribute.to_ascii_lowercase());
    let bytes = lower.as_bytes();
    let mut values = Vec::new();
    let mut cursor = 0usize;
    while let Some(offset) = lower[cursor..].find(&needle) {
        let start = cursor + offset;
        let before = start.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let boundary = before
            .map(|ch| ch.is_ascii_whitespace() || matches!(ch, b'<' | b'/' | b'=' | b'"' | b'\''))
            .unwrap_or(false);
        cursor = start + needle.len();
        if !boundary {
            continue;
        }
        let mut value_start = cursor;
        while bytes
            .get(value_start)
            .map(|ch| ch.is_ascii_whitespace())
            .unwrap_or(false)
        {
            value_start += 1;
        }
        let quote = bytes.get(value_start).copied();
        let (value_start, value_end) = if quote == Some(b'"') || quote == Some(b'\'') {
            let quote = quote.unwrap_or(b'"');
            let body_start = value_start + 1;
            match bytes[body_start..].iter().position(|ch| *ch == quote) {
                Some(length) => (body_start, body_start + length),
                None => continue,
            }
        } else {
            let end = bytes[value_start..]
                .iter()
                .position(|ch| ch.is_ascii_whitespace() || *ch == b'>')
                .map(|length| value_start + length)
                .unwrap_or(bytes.len());
            (value_start, end)
        };
        if value_end > value_start {
            values.push(html[value_start..value_end].trim().to_string());
        }
    }
    values.sort_unstable();
    values.dedup();
    values
}

fn same_origin_links(base: &str, html: &str, limit: usize) -> Vec<String> {
    let Some(base_origin) = http::origin_of(base) else {
        return Vec::new();
    };
    let mut links = BTreeSet::new();
    for attribute in ["href", "src", "action"] {
        for raw in attribute_values(html, attribute) {
            if raw.is_empty()
                || raw.starts_with('#')
                || raw.starts_with("javascript:")
                || raw.starts_with("mailto:")
                || raw.starts_with("tel:")
                || raw.starts_with("data:")
            {
                continue;
            }
            let Some(resolved) = http::resolve_redirect(base, &raw) else {
                continue;
            };
            if http::origin_of(&resolved).as_deref() == Some(base_origin.as_str()) {
                links.insert(resolved);
                if links.len() >= limit {
                    return links.into_iter().collect();
                }
            }
        }
    }
    links.into_iter().collect()
}

pub struct SameOriginLinks;

#[async_trait]
impl Module for SameOriginLinks {
    fn meta(&self) -> &'static ModuleMeta {
        &LINK_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        let url = params.str("url")?.to_string();
        let limit = params.u64v("max").unwrap_or(80).clamp(1, 200) as usize;
        let response = fetch(ctx, &url)?;
        let body = String::from_utf8_lossy(&response.body_preview);
        let links = same_origin_links(&response.requested_url, &body, limit);

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "page",
            format!(
                "{} {} · {} link(s) on this origin",
                response.status,
                response.reason,
                links.len()
            ),
        ));
        if !(200..400).contains(&response.status) {
            out.push(Finding::warn(
                "page status",
                format!("server answered {} for the requested page", response.status),
            ));
        }
        if links.is_empty() {
            out.push(Finding::warn(
                "links",
                "no same-origin links were found in the first 8 KiB; the page may be dynamic or untrusted",
            ));
        }
        for link in links.iter().take(24) {
            out.push(Finding::info("link", link.clone()));
        }
        if links.len() > 24 {
            out.push(Finding::info(
                "links truncated",
                format!("{} more link(s) are in the JSON data", links.len() - 24),
            ));
        }
        out.push(Finding::info(
            "limit",
            format!("stopped at {limit} link(s)"),
        ));
        out.note("only HTML attributes from one response are used; no off-origin URL is followed and no form is submitted");
        Ok(out.with_data(json!({
            "url": response.requested_url,
            "status": response.status,
            "limit": limit,
            "count": links.len(),
            "links": links,
        })))
    }
}

pub struct BoundedDiscovery;

#[async_trait]
impl Module for BoundedDiscovery {
    fn meta(&self) -> &'static ModuleMeta {
        &DISCOVERY_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        let base = params.str("url")?.trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(Error::bad("url", "URL must start with http:// or https://"));
        }
        let max = params.u64v("max").unwrap_or(12).clamp(1, 32) as usize;
        let mut out = ModuleOutput::new();
        out.push(Finding::info("base", base.clone()));
        out.push(Finding::info(
            "budget",
            format!("{} fixed path(s), one GET each; no wordlist expansion", max),
        ));

        let mut results: Vec<serde_json::Value> = Vec::new();
        let mut found = 0usize;
        for path in CANDIDATE_PATHS.iter().take(max) {
            ctx.check()?;
            let url = format!("{base}{path}");
            let response = match fetch(ctx, &url) {
                Ok(response) => response,
                Err(err) => {
                    out.push(Finding::info(format!("path {path}"), err.brief()));
                    results.push(json!({ "path": path, "error": err.brief() }));
                    continue;
                }
            };
            let length = response
                .header("content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(response.body_preview.len());
            let location = response.header("location").map(str::to_string);
            results.push(json!({
                "path": path,
                "status": response.status,
                "length": length,
                "content_type": response.header("content-type"),
                "location": location,
            }));
            if response.status == 404 {
                continue;
            }
            found += 1;
            let label = format!("path {path}");
            let detail = format!(
                "{} {} · {} bytes{}",
                response.status,
                response.reason,
                length,
                location
                    .as_ref()
                    .map(|to| format!(" · redirects to {to}"))
                    .unwrap_or_default()
            );
            if response.status >= 500 {
                out.push(Finding::warn(label, detail));
            } else {
                out.push(Finding::info(label, detail));
            }
        }
        out.push(Finding::info(
            "result",
            format!("{found} non-404 response(s) out of {max} path(s)"),
        ));
        out.note("fixed structural paths only; response bodies are read for length but never stored or printed; authentication is never attempted");
        Ok(out.with_data(json!({
            "base": base,
            "requested": max,
            "non_404": found,
            "results": results,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_quoted_and_unquoted_attributes() {
        let html = r#"<a href="/login">x</a><img src='/a.png'><form action=submit>"#;
        assert_eq!(attribute_values(html, "href"), vec!["/login".to_string()]);
        assert_eq!(attribute_values(html, "src"), vec!["/a.png".to_string()]);
        assert_eq!(attribute_values(html, "action"), vec!["submit".to_string()]);
        assert_eq!(attribute_values(html, "href").len(), 1);
    }

    #[test]
    fn keeps_same_origin_links_only() {
        let html = r##"<a href="/a">a</a><a href="https://other.example/b">b</a><a href="?q=1">q</a><a href="#top">top</a>"##;
        let links = same_origin_links("https://example.com/start", html, 10);
        assert_eq!(links.len(), 2);
        assert!(links
            .iter()
            .all(|link| link.starts_with("https://example.com/")));
        assert!(links.iter().any(|link| link.ends_with("/a")));
        assert_eq!(same_origin_links("https://example.com/", html, 1).len(), 1);
    }

    #[test]
    fn candidate_paths_are_fixed_and_unique() {
        let unique: BTreeSet<_> = CANDIDATE_PATHS.iter().collect();
        assert_eq!(unique.len(), CANDIDATE_PATHS.len());
        assert!(CANDIDATE_PATHS.iter().all(|path| path.starts_with('/')));
    }
}
