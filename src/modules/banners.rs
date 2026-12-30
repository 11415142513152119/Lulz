//! Protocol identification without authentication.
//!
//! FTP probing reads the greeting only. SSH performs a version exchange and
//! parses the server KEXINIT algorithm list without authenticating. SMB sends
//! one SMB2 NEGOTIATE request and reads the dialect and signing flags. No
//! credential, session setup, command or file operation is ever attempted.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::truncate;

static BANNERS_PARAMS: [ParamSpec; 4] = [
    ParamSpec {
        key: "host",
        label: "Host",
        kind: ParamKind::Text,
        default: "127.0.0.1",
        help: "Authorized host or IP; every socket is scope-checked first.",
    },
    ParamSpec {
        key: "ports",
        label: "Ports",
        kind: ParamKind::Text,
        default: "21,22,445",
        help: "Comma-separated TCP ports (maximum 8). Only 21, 22 and 445 get protocol-specific parsing.",
    },
    ParamSpec {
        key: "timeout_ms",
        label: "Timeout ms",
        kind: ParamKind::Number,
        default: "1200",
        help: "Per-socket connect and read timeout (200-5000).",
    },
    ParamSpec {
        key: "max",
        label: "Rows",
        kind: ParamKind::Number,
        default: "8",
        help: "Maximum findings shown (1-16).",
    },
];

static BANNERS_META: ModuleMeta = ModuleMeta {
    id: "recon.banners",
    name: "Protocol banners",
    category: Category::Network,
    summary: "Connects to bounded TCP ports for FTP greeting, SSH KEXINIT algorithms and SMB2 dialect/signing metadata. No authentication or command is sent.",
    params: &BANNERS_PARAMS,
};

pub struct Banners;

fn parse_ports(value: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let port: u16 = part
            .parse()
            .map_err(|_| Error::other(format!("'{part}' is not a TCP port")))?;
        if port == 0 {
            return Err(Error::other("port 0 is not connectable".to_string()));
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(Error::other(
            "at least one TCP port is required".to_string(),
        ));
    }
    if ports.len() > 8 {
        return Err(Error::other(
            "at most 8 banner ports are allowed".to_string(),
        ));
    }
    Ok(ports)
}

#[derive(Clone, Debug, Default)]
struct Probe {
    protocol: String,
    banner: String,
    details: Vec<(String, String)>,
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Extracts the server version line from an SSH identification exchange.
fn ssh_version(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .find(|line| line.starts_with("SSH-"))
        .map(|line| truncate(line.trim(), 120))
        .unwrap_or_default()
}

/// Parses the SSH_MSG_KEXINIT payload. The caller strips the transport framing.
fn ssh_kex_algorithms(payload: &[u8]) -> Option<Vec<String>> {
    if payload.first().copied()? != 20 || payload.len() < 17 {
        return None;
    }
    fn name_list(bytes: &[u8], offset: &mut usize) -> Option<Vec<String>> {
        let length = le_u32(bytes, *offset)? as usize;
        *offset += 4;
        let list = bytes.get(*offset..*offset + length)?;
        *offset += length;
        Some(
            String::from_utf8_lossy(list)
                .split(',')
                .filter(|name| !name.is_empty())
                .map(ToString::to_string)
                .collect(),
        )
    }
    let mut offset = 17;
    let kex = name_list(payload, &mut offset)?;
    let _host_key = name_list(payload, &mut offset)?;
    Some(kex)
}

fn ssh_legacy_algorithms(kex: &[String]) -> Vec<String> {
    kex.iter()
        .filter(|name| {
            name.as_str() == "diffie-hellman-group1-sha1"
                || name.as_str() == "diffie-hellman-group14-sha1"
                || name.as_str() == "diffie-hellman-group-exchange-sha1"
        })
        .cloned()
        .collect()
}

fn smb2_negotiate() -> Vec<u8> {
    let dialects: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
    let mut smb = Vec::with_capacity(110);
    smb.extend_from_slice(b"\xfeSMB");
    smb.extend_from_slice(&64u16.to_le_bytes());
    smb.extend_from_slice(&1u16.to_le_bytes());
    smb.extend_from_slice(&0u32.to_le_bytes());
    smb.extend_from_slice(&0u16.to_le_bytes());
    smb.extend_from_slice(&1u16.to_le_bytes());
    smb.extend_from_slice(&0u32.to_le_bytes());
    smb.extend_from_slice(&0u32.to_le_bytes());
    smb.extend_from_slice(&0u64.to_le_bytes());
    smb.extend_from_slice(&0xFEFFu32.to_le_bytes());
    smb.extend_from_slice(&0u32.to_le_bytes());
    smb.extend_from_slice(&0u64.to_le_bytes());
    smb.extend_from_slice(&[0u8; 16]);
    smb.extend_from_slice(&36u16.to_le_bytes());
    smb.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
    smb.extend_from_slice(&1u16.to_le_bytes());
    smb.extend_from_slice(&0u16.to_le_bytes());
    smb.extend_from_slice(&[0u8; 16]);
    smb.extend_from_slice(&0u32.to_le_bytes());
    smb.extend_from_slice(&0u32.to_le_bytes());
    smb.extend_from_slice(&0u32.to_le_bytes());
    for dialect in dialects {
        smb.extend_from_slice(&dialect.to_le_bytes());
    }
    let mut packet = Vec::with_capacity(smb.len() + 4);
    let length = (smb.len() as u32).to_be_bytes();
    packet.extend_from_slice(&length[1..]);
    packet.extend_from_slice(&smb);
    packet
}

fn dialect_label(dialect: u16) -> &'static str {
    match dialect {
        0x0202 => "SMB 2.0.2",
        0x0210 => "SMB 2.1",
        0x0300 => "SMB 3.0",
        0x0302 => "SMB 3.0.2",
        0x0311 => "SMB 3.1.1",
        _ => "SMB2-family dialect",
    }
}

/// Parses an SMB2 NEGOTIATE response, accepting either the bare SMB packet or
/// the NetBIOS session-service frame.
fn parse_smb_response(bytes: &[u8]) -> Option<(String, bool, bool)> {
    let smb = if bytes.len() > 4 && bytes[0..4] != [0xfe, b'S', b'M', b'B'] {
        &bytes[4..]
    } else {
        bytes
    };
    if smb.starts_with(b"\xffSMB") {
        return Some(("SMB 1".to_string(), false, true));
    }
    if !smb.starts_with(b"\xfeSMB") {
        return None;
    }
    let body = smb.get(64..)?;
    let dialect = le_u16(body, 4)?;
    let security_mode = le_u16(body, 2)?;
    Some((
        dialect_label(dialect).to_string(),
        security_mode & 0x0002 != 0,
        false,
    ))
}

async fn frame_read(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > 1_048_576 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unreasonable SMB frame length",
        ));
    }
    let mut packet = vec![0u8; length];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

async fn probe_ftp(stream: &mut tokio::net::TcpStream, timeout: Duration) -> Result<Probe> {
    let mut buffer = [0u8; 512];
    let count = tokio::time::timeout(timeout, stream.read(&mut buffer))
        .await
        .map_err(|_| Error::Net("FTP greeting timed out".to_string()))?
        .map_err(|err| Error::Net(err.to_string()))?;
    let greeting = String::from_utf8_lossy(&buffer[..count]).trim().to_string();
    Ok(Probe {
        protocol: "FTP".to_string(),
        banner: truncate(&greeting, 160),
        details: vec![(
            "note".to_string(),
            "greeting only; no USER, PASS, FEAT or command was sent".to_string(),
        )],
    })
}

async fn probe_ssh(stream: &mut tokio::net::TcpStream, timeout: Duration) -> Result<Probe> {
    let mut version = Vec::new();
    let mut byte = [0u8; 1];
    while version.len() < 300 {
        let count = tokio::time::timeout(timeout, stream.read(&mut byte))
            .await
            .map_err(|_| Error::Net("SSH version exchange timed out".to_string()))?
            .map_err(|err| Error::Net(err.to_string()))?;
        if count == 0 {
            return Err(Error::Net(
                "SSH peer closed during version exchange".to_string(),
            ));
        }
        version.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    let banner = ssh_version(&version);
    if !banner.starts_with("SSH-2.0-") {
        return Err(Error::Net("peer did not offer SSH-2.0".to_string()));
    }
    tokio::time::timeout(timeout, stream.write_all(b"SSH-2.0-LULZ?_probe\r\n"))
        .await
        .map_err(|_| Error::Net("SSH client identification timed out".to_string()))?
        .map_err(|err| Error::Net(err.to_string()))?;
    let packet = tokio::time::timeout(timeout, frame_read(stream))
        .await
        .map_err(|_| Error::Net("SSH KEXINIT timed out".to_string()))?
        .map_err(|err| Error::Net(err.to_string()))?;
    if packet.len() < 6 {
        return Err(Error::Net("SSH KEXINIT is too short".to_string()));
    }
    let padding = packet[4] as usize;
    let payload_end = packet.len().saturating_sub(padding);
    let payload = packet.get(5..payload_end).unwrap_or(&[]);
    let kex = ssh_kex_algorithms(payload).unwrap_or_default();
    let legacy = ssh_legacy_algorithms(&kex);
    let mut details = vec![(
        "kex algorithms".to_string(),
        if kex.is_empty() {
            "no algorithm list parsed".to_string()
        } else {
            truncate(&kex.join(","), 220)
        },
    )];
    if !legacy.is_empty() {
        details.push(("legacy kex".to_string(), truncate(&legacy.join(","), 120)));
    }
    Ok(Probe {
        protocol: "SSH".to_string(),
        banner,
        details,
    })
}

async fn probe_smb(stream: &mut tokio::net::TcpStream, timeout: Duration) -> Result<Probe> {
    let request = smb2_negotiate();
    tokio::time::timeout(timeout, stream.write_all(&request))
        .await
        .map_err(|_| Error::Net("SMB negotiate write timed out".to_string()))?
        .map_err(|err| Error::Net(err.to_string()))?;
    let packet = tokio::time::timeout(timeout, frame_read(stream))
        .await
        .map_err(|_| Error::Net("SMB negotiate read timed out".to_string()))?
        .map_err(|err| Error::Net(err.to_string()))?;
    let Some((dialect, signing, legacy)) = parse_smb_response(&packet) else {
        return Err(Error::Net(
            "SMB response was not a negotiate reply".to_string(),
        ));
    };
    let mut details = vec![
        ("dialect".to_string(), dialect.clone()),
        (
            "signing".to_string(),
            if legacy {
                "not assessable on SMB1".to_string()
            } else if signing {
                "required".to_string()
            } else {
                "not required".to_string()
            },
        ),
    ];
    if legacy {
        details.push((
            "risk".to_string(),
            "SMB1 response: obsolete dialect negotiated".to_string(),
        ));
    }
    Ok(Probe {
        protocol: "SMB".to_string(),
        banner: dialect,
        details,
    })
}

async fn probe(stream: &mut tokio::net::TcpStream, port: u16, timeout: Duration) -> Result<Probe> {
    match port {
        21 => probe_ftp(stream, timeout).await,
        22 => probe_ssh(stream, timeout).await,
        445 => probe_smb(stream, timeout).await,
        _ => {
            let mut buffer = [0u8; 512];
            let count = tokio::time::timeout(timeout, stream.read(&mut buffer))
                .await
                .map_err(|_| Error::Net("generic banner read timed out".to_string()))?
                .map_err(|err| Error::Net(err.to_string()))?;
            Ok(Probe {
                protocol: "TCP".to_string(),
                banner: truncate(String::from_utf8_lossy(&buffer[..count]).trim(), 160),
                details: Vec::new(),
            })
        }
    }
}

#[async_trait]
impl Module for Banners {
    fn meta(&self) -> &'static ModuleMeta {
        &BANNERS_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let host = params.str("host")?.to_string();
        let ports = parse_ports(params.str("ports")?)?;
        let timeout_ms = params.u64_or("timeout_ms", 1200).clamp(200, 5000);
        let timeout = Duration::from_millis(timeout_ms);
        let limit = params.u64_or("max", 8).clamp(1, 16) as usize;
        let authorization = ctx.authorize(&host)?;
        if authorization.addresses.is_empty() {
            return Err(Error::Net(format!("'{host}' did not resolve")));
        }
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "target",
            format!("{host} · {} port(s)", ports.len()),
        ));
        let mut reported = 0usize;
        let mut results = Vec::new();
        for port in ports {
            ctx.check()?;
            let socket = authorization
                .socket_addrs(port)
                .into_iter()
                .next()
                .ok_or_else(|| Error::Net("no authorized socket address".to_string()))?;
            let connection =
                tokio::time::timeout(timeout, tokio::net::TcpStream::connect(socket)).await;
            let mut stream = match connection {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    results.push(json!({
                        "port": port,
                        "state": "closed-or-filtered",
                        "error": err.to_string(),
                    }));
                    if reported < limit {
                        reported += 1;
                        out.push(Finding::info(
                            format!("tcp/{port}"),
                            format!("no listener or blocked: {err}"),
                        ));
                    }
                    continue;
                }
                Err(_) => {
                    results.push(json!({
                        "port": port,
                        "state": "connect-timeout",
                    }));
                    if reported < limit {
                        reported += 1;
                        out.push(Finding::info(
                            format!("tcp/{port}"),
                            "connect timed out; no banner requested",
                        ));
                    }
                    continue;
                }
            };
            match probe(&mut stream, port, timeout).await {
                Ok(result) => {
                    if reported < limit {
                        reported += 1;
                        out.push(Finding::ok(
                            format!("tcp/{port} {}", result.protocol),
                            if result.banner.is_empty() {
                                "service accepted a connection without a banner".to_string()
                            } else {
                                result.banner.clone()
                            },
                        ));
                        for (label, value) in result.details.iter() {
                            if reported < limit {
                                reported += 1;
                                out.push(Finding::info(
                                    format!("tcp/{port} {label}"),
                                    value.clone(),
                                ));
                            }
                        }
                    }
                    let legacy = result
                        .details
                        .iter()
                        .any(|(label, _)| label == "legacy kex" || label == "risk");
                    if legacy {
                        out.push(Finding::warn(
                            format!("tcp/{port} legacy protocol"),
                            "server offered an obsolete algorithm or dialect; review before relying on it",
                        ));
                    }
                    results.push(json!({
                        "port": port,
                        "state": "open",
                        "protocol": result.protocol,
                        "banner": result.banner,
                        "details": result.details
                            .iter()
                            .map(|(label, value)| json!({ "label": label, "value": value }))
                            .collect::<Vec<_>>(),
                    }));
                }
                Err(err) => {
                    results.push(json!({
                        "port": port,
                        "state": "protocol-error",
                        "error": err.to_string(),
                    }));
                    if reported < limit {
                        reported += 1;
                        out.push(Finding::info(
                            format!("tcp/{port}"),
                            format!("connected but the protocol exchange failed: {err}"),
                        ));
                    }
                }
            }
        }
        out.push(Finding::info(
            "coverage",
            format!(
                "{} port(s) attempted; no authentication was performed",
                results.len()
            ),
        ));
        out.note("FTP is greeting-only; SSH reads KEXINIT; SMB sends one negotiate request. Nothing is submitted or modified.");
        Ok(out.with_data(json!({
            "host": host,
            "ports": results,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bounded_port_lists() {
        assert_eq!(parse_ports("21, 22,445,22").unwrap(), vec![21, 22, 445]);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("1,2,3,4,5,6,7,8,9").is_err());
        assert!(parse_ports("http").is_err());
    }

    #[test]
    fn parses_ssh_kexinit_names() {
        let mut payload = vec![20u8];
        payload.extend_from_slice(&[0u8; 16]);
        for list in [
            "curve25519-sha256,diffie-hellman-group1-sha1",
            "ssh-ed25519",
        ] {
            payload.extend_from_slice(&(list.len() as u32).to_le_bytes());
            payload.extend_from_slice(list.as_bytes());
        }
        let kex = ssh_kex_algorithms(&payload).unwrap();
        assert_eq!(kex[0], "curve25519-sha256");
        assert_eq!(
            ssh_legacy_algorithms(&kex),
            vec!["diffie-hellman-group1-sha1"]
        );
    }

    #[test]
    fn parses_smb_negotiate_response() {
        let mut packet = vec![0u8; 4];
        packet.extend_from_slice(b"\xfeSMB");
        packet.extend_from_slice(&[0u8; 60]);
        packet.extend_from_slice(&65u16.to_le_bytes());
        packet.extend_from_slice(&3u16.to_le_bytes());
        packet.extend_from_slice(&0x0311u16.to_le_bytes());
        let (dialect, signing, legacy) = parse_smb_response(&packet).unwrap();
        assert_eq!(dialect, "SMB 3.1.1");
        assert!(signing);
        assert!(!legacy);
    }

    #[test]
    fn detects_smb1() {
        let mut packet = vec![0u8; 4];
        packet.extend_from_slice(b"\xffSMB");
        let (dialect, _, legacy) = parse_smb_response(&packet).unwrap();
        assert_eq!(dialect, "SMB 1");
        assert!(legacy);
    }
}
