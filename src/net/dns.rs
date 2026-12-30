//! Native DNS client: query construction, wire-format parsing (including name
//! compression) and UDP with TCP fallback for truncated answers.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::core::{Error, Result};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
/// EDNS(0) UDP payload size advertised with every query (DNS flag day value).
pub const EDNS_UDP_PAYLOAD: u16 = 1232;

#[derive(Clone, Debug)]
pub struct Record {
    pub name: String,
    pub kind: &'static str,
    pub ttl: u32,
    pub value: String,
}

pub fn kind_name(record_type: u16) -> &'static str {
    match record_type {
        TYPE_A => "A",
        TYPE_AAAA => "AAAA",
        TYPE_MX => "MX",
        TYPE_TXT => "TXT",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_PTR => "PTR",
        TYPE_SOA => "SOA",
        _ => "OTHER",
    }
}

pub fn qtype_from_str(text: &str) -> Option<u16> {
    match text.trim().to_ascii_uppercase().as_str() {
        "A" => Some(TYPE_A),
        "AAAA" => Some(TYPE_AAAA),
        "MX" => Some(TYPE_MX),
        "TXT" => Some(TYPE_TXT),
        "NS" => Some(TYPE_NS),
        "CNAME" => Some(TYPE_CNAME),
        "PTR" => Some(TYPE_PTR),
        "SOA" => Some(TYPE_SOA),
        _ => None,
    }
}

/// Reads system resolvers from `/etc/resolv.conf` when available. The bool is
/// `true` when the list came from the OS configuration rather than a fallback.
pub fn system_resolvers() -> (Vec<IpAddr>, bool) {
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        let mut servers: Vec<IpAddr> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                    servers.push(ip);
                }
            }
        }
        if !servers.is_empty() {
            return (servers, true);
        }
    }
    (
        vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])],
        false,
    )
}

/// Builds the reverse lookup name for an IPv4/IPv6 literal.
pub fn reverse_name(ip: &str) -> Option<String> {
    match ip.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            Some(format!(
                "{}.{}.{}.{}.in-addr.arpa",
                octets[3], octets[2], octets[1], octets[0]
            ))
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::new();
            for byte in v6.octets().iter().rev() {
                nibbles.push_str(&format!("{:x}.{:x}.", byte & 0x0F, byte >> 4));
            }
            Some(format!("{nibbles}ip6.arpa"))
        }
    }
}

fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(Error::bad("name", "query name is empty"));
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    buf.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 1]); // ancount, nscount, arcount (OPT)
    for label in trimmed.split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            return Err(Error::bad("name", "DNS label exceeds 63 bytes"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // class IN
                                                // EDNS(0): root name, OPT pseudo-record, 1232-byte payload, no options.
    buf.push(0);
    buf.extend_from_slice(&TYPE_OPT.to_be_bytes());
    buf.extend_from_slice(&EDNS_UDP_PAYLOAD.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0]); // extended rcode/version/flags
    buf.extend_from_slice(&[0, 0]); // rdlength
    Ok(buf)
}

/// Resolves `name`/`qtype` against `server` with a bounded timeout.
pub async fn query(
    server: IpAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<(Vec<Record>, Duration)> {
    let id = query_id();
    let message = build_query(id, name, qtype)?;
    let address = SocketAddr::new(server, 53);
    let start = Instant::now();

    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|err| Error::Dns(format!("udp bind failed: {err}")))?;
    socket
        .connect(address)
        .await
        .map_err(|err| Error::Dns(format!("udp connect failed: {err}")))?;
    socket
        .send(&message)
        .await
        .map_err(|err| Error::Dns(format!("udp send failed: {err}")))?;

    let mut buffer = vec![0u8; 4096];
    let received = match tokio::time::timeout(timeout, socket.recv(&mut buffer)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => return Err(Error::Dns(format!("udp receive failed: {err}"))),
        Err(_) => {
            return Err(Error::Dns(format!(
                "no response from {server} within {} ms",
                timeout.as_millis()
            )))
        }
    };
    buffer.truncate(received);
    let elapsed = start.elapsed();

    let parsed = parse_response(&buffer)?;
    if parsed.id != id {
        return Err(Error::Dns("response transaction id mismatch".to_string()));
    }
    if parsed.truncated {
        return tcp_query(address, &message, timeout).await;
    }
    Ok((parsed.records, elapsed))
}

/// Resolves over DNS-over-TLS (port 853), validating the resolver certificate
/// against the bundled Mozilla root store. The TCP length prefix is the same
/// framing used by plain DNS-over-TCP.
pub async fn query_tls(
    server: IpAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<(Vec<Record>, Duration)> {
    let id = query_id();
    let message = build_query(id, name, qtype)?;
    let start = Instant::now();
    let buffer = tokio::task::spawn_blocking(move || dot_exchange(server, &message, timeout))
        .await
        .map_err(|err| Error::Dns(format!("DoT task failed: {err}")))??;
    let parsed = parse_response(&buffer)?;
    if parsed.id != id {
        return Err(Error::Dns(
            "DoT response transaction id mismatch".to_string(),
        ));
    }
    Ok((parsed.records, start.elapsed()))
}

fn dot_exchange(server: IpAddr, message: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, StreamOwned};

    let address = SocketAddr::new(server, 853);
    let socket = std::net::TcpStream::connect_timeout(&address, timeout)
        .map_err(|err| Error::Dns(format!("DoT connect to {server}:853 failed: {err}")))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| Error::Dns(format!("DoT read timeout setup failed: {err}")))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| Error::Dns(format!("DoT write timeout setup failed: {err}")))?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Dns(format!("DoT TLS setup failed: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(server.to_string())
        .map_err(|err| Error::Dns(format!("DoT server name is invalid: {err}")))?;
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| Error::Dns(format!("DoT client setup failed: {err}")))?;
    let mut stream = StreamOwned::new(connection, socket);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|err| Error::Dns(format!("DoT handshake with {server} failed: {err}")))?;

    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
    framed.extend_from_slice(message);
    stream
        .write_all(&framed)
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Dns(format!("DoT write failed: {err}")))?;

    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .map_err(|err| Error::Dns(format!("DoT response header failed: {err}")))?;
    let size = u16::from_be_bytes(length) as usize;
    if size == 0 {
        return Err(Error::Dns("empty DoT response".to_string()));
    }
    let mut buffer = vec![0u8; size];
    stream
        .read_exact(&mut buffer)
        .map_err(|err| Error::Dns(format!("DoT response body failed: {err}")))?;
    Ok(buffer)
}

async fn tcp_query(
    address: SocketAddr,
    message: &[u8],
    timeout: Duration,
) -> Result<(Vec<Record>, Duration)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let start = Instant::now();
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .map_err(|err| Error::Dns(format!("tcp connect failed: {err}")))?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
    framed.extend_from_slice(message);
    stream
        .write_all(&framed)
        .await
        .map_err(|err| Error::Dns(format!("tcp write failed: {err}")))?;

    let mut length = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut length))
        .await
        .map_err(|_| Error::Dns("tcp response timed out".to_string()))?
        .map_err(|err| Error::Dns(format!("tcp read failed: {err}")))?;
    let size = u16::from_be_bytes(length) as usize;
    if size == 0 {
        return Err(Error::Dns("empty tcp response".to_string()));
    }
    let mut buffer = vec![0u8; size];
    tokio::time::timeout(timeout, stream.read_exact(&mut buffer))
        .await
        .map_err(|_| Error::Dns("tcp response body timed out".to_string()))?
        .map_err(|err| Error::Dns(format!("tcp read failed: {err}")))?;

    let parsed = parse_response(&buffer)?;
    Ok((parsed.records, start.elapsed()))
}

/// Resolves over DNS-over-HTTPS (RFC 8484), validating the resolver certificate
/// against the bundled Mozilla root store. The query is sent as a single
/// application/dns-message POST to /dns-query on port 443.
pub async fn query_https(
    server: IpAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<(Vec<Record>, Duration)> {
    let id = query_id();
    let message = build_query(id, name, qtype)?;
    let start = Instant::now();
    let buffer = tokio::task::spawn_blocking(move || doh_exchange(server, &message, timeout))
        .await
        .map_err(|err| Error::Dns(format!("DoH task failed: {err}")))??;
    let parsed = parse_response(&buffer)?;
    if parsed.id != id {
        return Err(Error::Dns(
            "DoH response transaction id mismatch".to_string(),
        ));
    }
    Ok((parsed.records, start.elapsed()))
}

fn doh_exchange(server: IpAddr, message: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, StreamOwned};

    let address = SocketAddr::new(server, 443);
    let socket = std::net::TcpStream::connect_timeout(&address, timeout)
        .map_err(|err| Error::Dns(format!("DoH connect to {server}:443 failed: {err}")))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| Error::Dns(format!("DoH read timeout setup failed: {err}")))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| Error::Dns(format!("DoH write timeout setup failed: {err}")))?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Dns(format!("DoH TLS setup failed: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(server.to_string())
        .map_err(|err| Error::Dns(format!("DoH server name is invalid: {err}")))?;
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| Error::Dns(format!("DoH client setup failed: {err}")))?;
    let mut stream = StreamOwned::new(connection, socket);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|err| Error::Dns(format!("DoH handshake with {server} failed: {err}")))?;

    let request = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {server}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nUser-Agent: LULZ?/{} (DNS-over-HTTPS)\r\nConnection: close\r\n\r\n",
        message.len(),
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(message))
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Dns(format!("DoH write failed: {err}")))?;

    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buffer[..n]);
                if raw.len() > 128 * 1024 {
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
            Err(err) => return Err(Error::Dns(format!("DoH response read failed: {err}"))),
        }
    }
    decode_http_body(&raw)
}

fn decode_http_body(raw: &[u8]) -> Result<Vec<u8>> {
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| Error::Dns("DoH response did not contain complete headers".to_string()))?;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| Error::Dns(format!("malformed DoH status line: {status_line}")))?;
    if status != 200 {
        return Err(Error::Dns(format!("DoH resolver answered HTTP {status}")));
    }
    let mut chunked = false;
    let mut content_type_ok = false;
    let mut content_length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type_ok = value
                .to_ascii_lowercase()
                .starts_with("application/dns-message");
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<usize>().ok();
        }
    }
    if !content_type_ok {
        return Err(Error::Dns(
            "DoH resolver did not advertise application/dns-message".to_string(),
        ));
    }
    let body = &raw[header_end + 4..];
    let decoded = if chunked {
        decode_chunked(body)?
    } else if let Some(length) = content_length {
        if body.len() < length {
            return Err(Error::Dns(format!(
                "DoH body truncated: {}/{} bytes",
                body.len(),
                length
            )));
        }
        body[..length].to_vec()
    } else {
        body.to_vec()
    };
    if decoded.len() > 65_535 {
        return Err(Error::Dns("DoH response exceeds 65535 bytes".to_string()));
    }
    Ok(decoded)
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut offset = 0usize;
    loop {
        let line_end = body[offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|pos| offset + pos)
            .ok_or_else(|| Error::Dns("DoH chunked body has no size line".to_string()))?;
        let size_text = std::str::from_utf8(&body[offset..line_end])
            .map_err(|_| Error::Dns("DoH chunk size is not ASCII".to_string()))?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Error::Dns(format!("invalid DoH chunk size: {size_text}")))?;
        offset = line_end + 2;
        if size == 0 {
            break;
        }
        if offset + size > body.len() {
            return Err(Error::Dns("DoH chunk exceeds body".to_string()));
        }
        decoded.extend_from_slice(&body[offset..offset + size]);
        offset += size;
        if body.get(offset..offset + 2) != Some(b"\r\n") {
            return Err(Error::Dns("DoH chunk missing terminator".to_string()));
        }
        offset += 2;
    }
    Ok(decoded)
}

#[derive(Debug)]
struct ParsedResponse {
    id: u16,
    truncated: bool,
    records: Vec<Record>,
}

fn parse_response(buffer: &[u8]) -> Result<ParsedResponse> {
    if buffer.len() < 12 {
        return Err(Error::Dns("response shorter than DNS header".to_string()));
    }
    let id = u16::from_be_bytes([buffer[0], buffer[1]]);
    let flags = u16::from_be_bytes([buffer[2], buffer[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(Error::Dns(format!(
            "resolver returned {}",
            rcode_name(rcode)
        )));
    }
    let truncated = flags & 0x0200 != 0;
    let question_count = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
    let answer_count = u16::from_be_bytes([buffer[6], buffer[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..question_count {
        read_name(buffer, &mut offset)?;
        offset += 4; // qtype + qclass
        if offset > buffer.len() {
            return Err(Error::Dns("truncated question section".to_string()));
        }
    }

    let mut records = Vec::new();
    for _ in 0..answer_count {
        let name = read_name(buffer, &mut offset)?;
        if offset + 10 > buffer.len() {
            break;
        }
        let record_type = u16::from_be_bytes([buffer[offset], buffer[offset + 1]]);
        let ttl = u32::from_be_bytes([
            buffer[offset + 4],
            buffer[offset + 5],
            buffer[offset + 6],
            buffer[offset + 7],
        ]);
        let data_len = u16::from_be_bytes([buffer[offset + 8], buffer[offset + 9]]) as usize;
        offset += 10;
        if offset + data_len > buffer.len() {
            break;
        }
        let data_offset = offset;
        let value = match record_type {
            TYPE_A if data_len == 4 => format!(
                "{}.{}.{}.{}",
                buffer[data_offset],
                buffer[data_offset + 1],
                buffer[data_offset + 2],
                buffer[data_offset + 3]
            ),
            TYPE_AAAA if data_len == 16 => {
                let mut text = String::new();
                for chunk in 0..8 {
                    if chunk > 0 {
                        text.push(':');
                    }
                    text.push_str(&format!(
                        "{:x}",
                        u16::from_be_bytes([
                            buffer[data_offset + chunk * 2],
                            buffer[data_offset + chunk * 2 + 1]
                        ])
                    ));
                }
                text
            }
            TYPE_MX if data_len >= 3 => {
                let preference = u16::from_be_bytes([buffer[data_offset], buffer[data_offset + 1]]);
                let mut cursor = data_offset + 2;
                let exchange = read_name(buffer, &mut cursor)?;
                format!("{preference} {exchange}")
            }
            TYPE_TXT => {
                let mut cursor = data_offset;
                let end = data_offset + data_len;
                let mut text = String::new();
                while cursor < end {
                    let length = buffer[cursor] as usize;
                    cursor += 1;
                    if cursor + length > end {
                        break;
                    }
                    text.push_str(&String::from_utf8_lossy(&buffer[cursor..cursor + length]));
                    cursor += length;
                }
                text
            }
            TYPE_NS | TYPE_CNAME | TYPE_PTR => {
                let mut cursor = data_offset;
                read_name(buffer, &mut cursor)?
            }
            TYPE_SOA => {
                let mut cursor = data_offset;
                let primary = read_name(buffer, &mut cursor)?;
                let responsible = read_name(buffer, &mut cursor)?;
                let serial = if cursor + 4 <= buffer.len() {
                    u32::from_be_bytes([
                        buffer[cursor],
                        buffer[cursor + 1],
                        buffer[cursor + 2],
                        buffer[cursor + 3],
                    ])
                } else {
                    0
                };
                format!("{primary} {responsible} serial {serial}")
            }
            _ => format!("<{data_len} bytes>"),
        };
        records.push(Record {
            name,
            kind: kind_name(record_type),
            ttl,
            value,
        });
        offset = data_offset + data_len;
    }

    Ok(ParsedResponse {
        id,
        truncated,
        records,
    })
}

fn read_name(buffer: &[u8], offset: &mut usize) -> Result<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = *offset;
    let mut jumped = false;
    let mut guard = 0;

    loop {
        guard += 1;
        if guard > 64 {
            return Err(Error::Dns("DNS name compression loop detected".to_string()));
        }
        if cursor >= buffer.len() {
            return Err(Error::Dns("DNS name runs past packet end".to_string()));
        }
        let length = buffer[cursor];
        if length == 0 {
            cursor += 1;
            if !jumped {
                *offset = cursor;
            }
            break;
        }
        if length & 0xC0 == 0xC0 {
            if cursor + 1 >= buffer.len() {
                return Err(Error::Dns("truncated DNS compression pointer".to_string()));
            }
            let pointer = (((length & 0x3F) as usize) << 8) | buffer[cursor + 1] as usize;
            if !jumped {
                *offset = cursor + 2;
            }
            jumped = true;
            cursor = pointer;
            continue;
        }
        let length = length as usize;
        if cursor + 1 + length > buffer.len() {
            return Err(Error::Dns("truncated DNS label".to_string()));
        }
        labels.push(String::from_utf8_lossy(&buffer[cursor + 1..cursor + 1 + length]).into_owned());
        cursor += 1 + length;
    }

    Ok(if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    })
}

fn rcode_name(code: u16) -> &'static str {
    match code {
        1 => "FORMERR (malformed query)",
        2 => "SERVFAIL (server failure)",
        3 => "NXDOMAIN (name does not exist)",
        4 => "NOTIMP (not implemented)",
        5 => "REFUSED (query refused)",
        _ => "an error",
    }
}

fn query_id() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (nanos as u16) ^ 0x4c55
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertises_edns0_in_additional_section() {
        let message = build_query(0x2222, "example.com", TYPE_A).unwrap();
        assert_eq!(u16::from_be_bytes([message[10], message[11]]), 1);
        let tail = &message[message.len() - 11..];
        assert_eq!(tail[0], 0, "OPT owner is the root name");
        assert_eq!(u16::from_be_bytes([tail[1], tail[2]]), TYPE_OPT);
        assert_eq!(u16::from_be_bytes([tail[3], tail[4]]), EDNS_UDP_PAYLOAD);
        assert_eq!(u16::from_be_bytes([tail[9], tail[10]]), 0);
    }

    #[test]
    fn encodes_query_name_and_type() {
        let message = build_query(0x1234, "example.com", TYPE_MX).unwrap();
        assert_eq!(&message[0..2], &[0x12, 0x34]);
        assert_eq!(message[12], 7);
        assert_eq!(&message[13..20], b"example");
        assert_eq!(message[20], 3);
        assert_eq!(&message[21..24], b"com");
        let qtype = u16::from_be_bytes([message[25], message[26]]);
        assert_eq!(qtype, TYPE_MX);
    }

    #[test]
    fn rejects_overlong_labels() {
        let long = "a".repeat(64);
        assert!(build_query(1, &long, TYPE_A).is_err());
    }

    #[test]
    fn reads_compressed_names() {
        // "www" at 12..17, then a pointer to 12 at offset 17.
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[3, b'w', b'w', b'w', 0]);
        packet.extend_from_slice(&[0xC0, 12]);
        let mut offset = 12usize;
        let name = read_name(&packet, &mut offset).unwrap();
        assert_eq!(name, "www");
        assert_eq!(offset, 17);

        // Following the pointer must resolve the same name and advance past it.
        let mut pointer_offset = 17usize;
        let followed = read_name(&packet, &mut pointer_offset).unwrap();
        assert_eq!(followed, "www");
        assert_eq!(pointer_offset, 19);
    }

    #[test]
    fn parses_a_record_response() {
        let mut packet = vec![
            0x4c, 0x55, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        packet.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
        ]);
        packet.push(0);
        packet.extend_from_slice(&TYPE_A.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0xC0, 12]);
        packet.extend_from_slice(&TYPE_A.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[93, 184, 216, 34]);

        let parsed = parse_response(&packet).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].name, "example.com");
        assert_eq!(parsed.records[0].kind, "A");
        assert_eq!(parsed.records[0].value, "93.184.216.34");
        assert_eq!(parsed.records[0].ttl, 60);
    }

    #[test]
    fn maps_rcodes_to_errors() {
        let mut packet = vec![0, 1, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
        packet.push(0);
        let error = parse_response(&packet).unwrap_err();
        assert!(error.to_string().contains("NXDOMAIN"));
    }

    #[test]
    fn builds_reverse_names() {
        assert_eq!(
            reverse_name("192.0.2.10").as_deref(),
            Some("10.2.0.192.in-addr.arpa")
        );
        assert!(reverse_name("::1").unwrap().ends_with("ip6.arpa"));
        assert!(reverse_name("not-an-ip").is_none());
    }
    #[test]
    fn decodes_doh_content_length_and_chunked_bodies() {
        let sized = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(decode_http_body(sized).unwrap(), b"abc");

        let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n";
        assert_eq!(decode_http_body(chunked).unwrap(), b"abc");
    }

    #[test]
    fn rejects_doh_responses_without_dns_media_type() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";
        assert!(decode_http_body(raw).is_err());
    }
}
