//! Minimal HTTP/1.1 client used for security header auditing. It performs a single
//! GET, does not follow redirects and does not send credentials or cookies.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::core::{Error, Result};
use crate::net::tls::TlsSummary;

pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body_preview: Vec<u8>,
    pub elapsed: Duration,
    pub tls: Option<TlsSummary>,
    pub requested_url: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn headers_named(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

struct Target {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_target(url: &str) -> Result<Target> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(Error::bad("url", "URL is empty"));
    }
    let (tls, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (false, rest)
    } else {
        (false, trimmed)
    };
    if rest.is_empty() {
        return Err(Error::bad("url", "URL has no host"));
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let path = if path.is_empty() || path.starts_with('?') {
        format!("/{}", path.trim_start_matches('?'))
    } else {
        path.to_string()
    };
    let path = if path.starts_with('?') {
        "/".to_string()
    } else {
        path
    };
    let path = path.split('#').next().unwrap_or("/").to_string();

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:443
        match stripped.split_once(']') {
            Some((ip, rest)) => {
                let port = rest
                    .strip_prefix(':')
                    .and_then(|value| value.parse::<u16>().ok())
                    .unwrap_or(if tls { 443 } else { 80 });
                (ip.to_string(), port)
            }
            None => return Err(Error::bad("url", "unterminated IPv6 literal")),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() => {
                let port: u16 = port
                    .parse()
                    .map_err(|_| Error::bad("url", format!("`{port}` is not a port")))?;
                (host.to_string(), port)
            }
            _ => (authority.to_string(), if tls { 443 } else { 80 }),
        }
    };

    if host.is_empty() {
        return Err(Error::bad("url", "URL has no host"));
    }

    Ok(Target {
        tls,
        host,
        port,
        path,
    })
}

/// Resolves a `Location` header against the URL that produced it. Only HTTP(S)
/// targets are returned; fragments are stripped and dot segments are normalized.
pub fn resolve_redirect(base: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty() {
        return None;
    }
    let location = location.split('#').next().unwrap_or("");
    if location.starts_with("//") {
        // protocol-relative URL, handled below with the base scheme
    } else if let Some(colon) = location.find(':') {
        let scheme = &location[..colon];
        if !scheme.contains('/')
            && !scheme.is_empty()
            && scheme
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
            && !scheme.eq_ignore_ascii_case("http")
            && !scheme.eq_ignore_ascii_case("https")
        {
            return None;
        }
    }
    let base = parse_target(base).ok()?;
    let authority = if base.host.contains(':') {
        format!("[{}]:{}", base.host, base.port)
    } else if (base.tls && base.port == 443) || (!base.tls && base.port == 80) {
        base.host.clone()
    } else {
        format!("{}:{}", base.host, base.port)
    };
    let scheme = if base.tls { "https" } else { "http" };
    let candidate = if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if let Some(rest) = location.strip_prefix("//") {
        format!("{scheme}://{rest}")
    } else if location.starts_with('/') {
        format!("{scheme}://{authority}{location}")
    } else {
        let directory = match base.path.rfind('/') {
            Some(index) => &base.path[..=index],
            None => "/",
        };
        format!("{scheme}://{authority}{directory}{location}")
    };
    let parsed = parse_target(&candidate).ok()?;
    if parsed.host.is_empty() {
        return None;
    }
    let path = normalize_path(&parsed.path);
    Some(format!(
        "{}://{}{}",
        if parsed.tls { "https" } else { "http" },
        if parsed.host.contains(':') {
            format!("[{}]:{}", parsed.host, parsed.port)
        } else if (parsed.tls && parsed.port == 443) || (!parsed.tls && parsed.port == 80) {
            parsed.host
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        },
        path
    ))
}

fn normalize_path(path: &str) -> String {
    let (path_part, query) = match path.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (path, None),
    };
    let trailing = path_part.ends_with('/') && path_part.len() > 1;
    let mut segments: Vec<&str> = Vec::new();
    for segment in path_part.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut normalized = format!("/{}", segments.join("/"));
    if trailing && !normalized.ends_with('/') {
        normalized.push('/');
    }
    if let Some(query) = query {
        normalized.push('?');
        normalized.push_str(query);
    }
    normalized
}

enum Connection {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Connection::Plain(stream) => stream.read(buffer),
            Connection::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        match self {
            Connection::Plain(stream) => stream.write(buffer),
            Connection::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Connection::Plain(stream) => stream.flush(),
            Connection::Tls(stream) => stream.flush(),
        }
    }
}

/// Absolute origin (`scheme://host[:port]`) of a URL, using the same parser
/// as the request path so callers compare exactly what will be dialled.
pub fn origin_of(url: &str) -> Option<String> {
    let target = parse_target(url).ok()?;
    let host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let default_port = if target.tls { 443 } else { 80 };
    let scheme = if target.tls { "https" } else { "http" };
    if target.port == default_port {
        Some(format!("{scheme}://{host}"))
    } else {
        Some(format!("{scheme}://{host}:{}", target.port))
    }
}

/// Parsed request target used by tests that need the exact host, port and path.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct UrlParts {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[cfg(test)]
pub fn parse_url_parts(url: &str) -> Result<UrlParts> {
    let target = parse_target(url)?;
    Ok(UrlParts {
        tls: target.tls,
        host: target.host,
        port: target.port,
        path: target.path,
    })
}

/// One generic HTTP/1.1 request. The request is always sent on a fresh
/// connection with `Connection: close`; the body is read once and the
/// connection is dropped.
pub struct RequestOptions<'a> {
    pub method: &'a str,
    pub path_override: Option<&'a str>,
    /// Extra request headers, applied after the defaults. A header named `Host`
    /// or `User-Agent` replaces the generated one.
    pub headers: &'a [(String, String)],
    pub body: Option<&'a [u8]>,
    pub timeout: Duration,
    /// Dial these addresses directly and never resolve the URL host again.
    pub addresses: Option<&'a [IpAddr]>,
    /// Maximum response body bytes retained.
    pub max_body: usize,
    /// Validate the TLS chain instead of using the inspection verifier.
    pub authenticated_tls: bool,
    pub user_agent: &'a str,
    pub accept: &'a str,
}

/// Complete raw response used by API and analysis callers.
pub struct RawResponse {
    pub status: u16,
    pub reason: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed: Duration,
    pub tls: Option<TlsSummary>,
    pub requested_url: String,
}

/// Percent-encodes one query value (RFC 3986 unreserved characters kept).
#[cfg(test)]
pub fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn sanitize_header(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

/// Sends one request against an already-authorized address set.
pub fn request(url: &str, options: &RequestOptions) -> Result<RawResponse> {
    let mut target = parse_target(url)?;
    if let Some(path) = options
        .path_override
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        if !path.starts_with('/') {
            return Err(Error::bad("path", "request path must start with `/`"));
        }
        target.path = path.to_string();
    }

    let address = match options.addresses.and_then(|list| list.first()) {
        Some(address) => SocketAddr::new(*address, target.port),
        None => (target.host.as_str(), target.port)
            .to_socket_addrs()
            .map_err(|err| Error::Net(format!("could not resolve `{}`: {err}", target.host)))?
            .next()
            .ok_or_else(|| Error::Net(format!("`{}` resolved to no addresses", target.host)))?,
    };

    let start = Instant::now();
    let socket = TcpStream::connect_timeout(&address, options.timeout).map_err(|err| {
        Error::Net(format!(
            "could not connect to {}:{}: {err}",
            target.host, target.port
        ))
    })?;
    socket
        .set_read_timeout(Some(options.timeout))
        .map_err(|err| Error::Net(format!("could not set read timeout: {err}")))?;
    socket
        .set_write_timeout(Some(options.timeout))
        .map_err(|err| Error::Net(format!("could not set write timeout: {err}")))?;

    let (mut connection, tls_summary) = if target.tls {
        if options.authenticated_tls {
            let stream =
                crate::net::tls::handshake_authenticated(&target.host, socket, options.timeout)?;
            (Connection::Tls(Box::new(stream)), None)
        } else {
            let (stream, summary) =
                crate::net::tls::handshake(&target.host, socket, options.timeout)?;
            (Connection::Tls(Box::new(stream)), Some(summary))
        }
    } else {
        (Connection::Plain(socket), None)
    };

    let host_header = if (target.tls && target.port == 443) || (!target.tls && target.port == 80) {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    };

    let has_header = |name: &str| {
        options
            .headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(name))
    };
    let mut head = format!("{} {} HTTP/1.1\r\n", options.method, target.path);
    if !has_header("Host") {
        head.push_str(&format!("Host: {host_header}\r\n"));
    }
    if !has_header("User-Agent") {
        head.push_str(&format!("User-Agent: {}\r\n", options.user_agent));
    }
    if !has_header("Accept") {
        head.push_str(&format!("Accept: {}\r\n", options.accept));
    }
    if !has_header("Accept-Encoding") {
        head.push_str("Accept-Encoding: identity\r\n");
    }
    for (name, value) in options.headers {
        head.push_str(&format!(
            "{}: {}\r\n",
            sanitize_header(name),
            sanitize_header(value)
        ));
    }
    if let Some(body) = options.body {
        if !has_header("Content-Length") {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    head.push_str("Connection: close\r\n\r\n");

    connection
        .write_all(head.as_bytes())
        .and_then(|_| {
            if let Some(body) = options.body {
                connection.write_all(body)
            } else {
                Ok(())
            }
        })
        .and_then(|_| connection.flush())
        .map_err(|err| Error::Net(format!("request write failed: {err}")))?;

    let budget = options.max_body.saturating_add(64 * 1024);
    let mut raw = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match connection.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buffer[..n]);
                if raw.len() >= budget {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(err) => return Err(Error::Net(format!("response read failed: {err}"))),
        }
    }
    let elapsed = start.elapsed();

    let header_end = find_header_end(&raw).ok_or_else(|| {
        Error::Net("response did not contain a complete header block".to_string())
    })?;
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let raw_body = &raw[header_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().unwrap_or_default().to_string();
    let status: u16 = status_parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| Error::Net(format!("malformed status line: `{status_line}`")))?;
    let reason = status_parts.next().unwrap_or_default().to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }

    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked(raw_body, options.max_body)
    } else if let Some(length) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
    {
        let limit = length.min(raw_body.len()).min(options.max_body);
        raw_body[..limit].to_vec()
    } else {
        raw_body[..raw_body.len().min(options.max_body)].to_vec()
    };

    Ok(RawResponse {
        status,
        reason,
        version,
        headers,
        body,
        elapsed,
        tls: tls_summary,
        requested_url: url.to_string(),
    })
}

/// Decodes an HTTP/1.1 chunked body, stopping at `max` bytes. A truncated or
/// malformed stream returns the bytes decoded so far rather than failing the
/// whole request.
fn decode_chunked(raw: &[u8], max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() && out.len() < max {
        let Some(line_end) = raw[cursor..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            break;
        };
        let line = String::from_utf8_lossy(&raw[cursor..cursor + line_end]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        cursor += line_end + 2;
        if size == 0 {
            break;
        }
        let available = raw.len().saturating_sub(cursor);
        let take = size.min(available).min(max - out.len());
        out.extend_from_slice(&raw[cursor..cursor + take]);
        cursor += size;
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        } else {
            break;
        }
    }
    out
}

/// Performs a single GET request against an already-authorized address set.
///
/// When `addresses` is non-empty the first entry is dialled directly and the
/// URL host is never resolved again, closing the window between the scope
/// check and the connection. The host name is still used for the Host header
/// and TLS SNI.
pub fn request_pinned(
    url: &str,
    path_override: Option<&str>,
    timeout: Duration,
    addresses: Option<&[IpAddr]>,
) -> Result<HttpResponse> {
    let options = RequestOptions {
        method: "GET",
        path_override,
        headers: &[],
        body: None,
        timeout,
        addresses,
        max_body: 8192,
        authenticated_tls: false,
        user_agent: concat!(
            "LULZ?/",
            env!("CARGO_PKG_VERSION"),
            " (security header audit)"
        ),
        accept: "*/*",
    };
    let response = request(url, &options)?;
    Ok(HttpResponse {
        status: response.status,
        reason: response.reason,
        version: response.version,
        headers: response.headers,
        body_preview: response.body,
        elapsed: response.elapsed,
        tls: response.tls,
        requested_url: response.requested_url,
    })
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_drop_default_ports() {
        assert_eq!(
            origin_of("https://example.com/a").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            origin_of("https://example.com:8443/a").as_deref(),
            Some("https://example.com:8443")
        );
        assert_eq!(
            origin_of("http://[::1]:8080/x").as_deref(),
            Some("http://[::1]:8080")
        );
        assert_eq!(origin_of(""), None);
    }

    #[test]
    fn parses_urls() {
        let target = parse_target("https://example.com/path?x=1").unwrap();
        assert!(target.tls);
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/path?x=1");

        let target = parse_target("http://example.com:8080").unwrap();
        assert_eq!(target.port, 8080);
        assert_eq!(target.path, "/");

        let target = parse_target("[::1]:8443/x").unwrap();
        assert_eq!(target.host, "::1");
        assert_eq!(target.port, 8443);

        assert!(parse_target("   ").is_err());
    }

    #[test]
    fn resolves_redirect_forms() {
        assert_eq!(
            resolve_redirect("https://example.com/a/b?x=1", "/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "c").as_deref(),
            Some("https://example.com/a/c")
        );
        assert_eq!(
            resolve_redirect("http://example.com:8080/x", "//other.test/y").as_deref(),
            Some("http://other.test/y")
        );
        assert_eq!(
            resolve_redirect("https://example.com/a/../b", "/c").as_deref(),
            Some("https://example.com/c")
        );
        assert!(resolve_redirect("https://example.com", "mailto:a@b.test").is_none());
    }

    #[test]
    fn finds_header_terminator() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nbody";
        assert_eq!(find_header_end(raw), Some(26));
        assert_eq!(find_header_end(b"incomplete"), None);
    }

    #[test]
    fn decodes_chunked_bodies() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw, 64), b"Wikipedia");
        assert_eq!(decode_chunked(b"3\r\nabc", 64), b"abc");
        assert_eq!(decode_chunked(raw, 4), b"Wiki");
        assert_eq!(decode_chunked(b"zz\r\n", 64), b"");
    }

    #[test]
    fn request_round_trips_against_a_local_server() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 2048];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            );
        });
        let headers = [("x-module".to_string(), "test".to_string())];
        let options = RequestOptions {
            method: "GET",
            path_override: None,
            headers: &headers,
            body: None,
            timeout: Duration::from_secs(3),
            addresses: None,
            max_body: 64,
            authenticated_tls: false,
            user_agent: "test",
            accept: "*/*",
        };
        let response = request(&format!("http://{address}/x"), &options).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello world");
        handle.join().unwrap();
    }

    #[test]
    fn encodes_query_values() {
        assert_eq!(encode_query("a b+c/d?e=f&g"), "a%20b%2Bc%2Fd%3Fe%3Df%26g");
        assert_eq!(encode_query("user@example.com"), "user%40example.com");
    }

    #[test]
    fn exposes_url_parts() {
        let parts = parse_url_parts("https://example.com:8443/a?b=1").unwrap();
        assert!(parts.tls);
        assert_eq!(parts.host, "example.com");
        assert_eq!(parts.port, 8443);
        assert_eq!(parts.path, "/a?b=1");
    }
}
