//! Bounded, rate-limited TCP connect scanning with explicit authorization scope.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

use crate::core::{Error, Result};
use crate::engine::{CancelToken, ModuleContext};
use crate::utils::banner_line;

#[derive(Clone, Debug)]
pub struct PortHit {
    pub port: u16,
    pub latency: Duration,
    pub banner: Option<String>,
}

/// Parses `22,80,443,8000-8010` into a de-duplicated, capped port list.
pub fn parse_ports(spec: &str, max_ports: usize) -> Result<Vec<u16>> {
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for part in spec.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .trim()
                .parse()
                .map_err(|_| Error::bad("ports", format!("`{part}` has an invalid range start")))?;
            let end: u16 = end
                .trim()
                .parse()
                .map_err(|_| Error::bad("ports", format!("`{part}` has an invalid range end")))?;
            if start > end {
                return Err(Error::bad("ports", format!("`{part}` is reversed")));
            }
            for port in start..=end {
                ports.insert(port);
                if ports.len() > max_ports {
                    return Err(Error::bad(
                        "ports",
                        format!("more than the {max_ports} port budget configured in settings"),
                    ));
                }
            }
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| Error::bad("ports", format!("`{part}` is not a port number")))?;
            ports.insert(port);
        }
        if ports.len() > max_ports {
            return Err(Error::bad(
                "ports",
                format!("more than the {max_ports} port budget configured in settings"),
            ));
        }
    }
    if ports.is_empty() {
        return Err(Error::bad("ports", "no ports were provided"));
    }
    Ok(ports.into_iter().collect())
}

/// Connects to each port once, bounded by `concurrency` and paced to avoid
/// saturating the target or the local stack.
///
/// `addresses` comes from the scope service's pinned resolution; the scanner
/// never performs its own DNS lookup.
pub async fn scan(
    target: &str,
    addresses: &[IpAddr],
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    cancel: &CancelToken,
    progress: Option<&ModuleContext>,
) -> Result<Vec<PortHit>> {
    let Some(address) = addresses.first().copied() else {
        return Err(Error::Net(format!(
            "`{target}` has no authorized addresses to scan"
        )));
    };

    let semaphore = Arc::new(Semaphore::new(concurrency.clamp(1, 256)));
    let total = ports.len() as u32;
    let mut tasks = tokio::task::JoinSet::new();

    for &port in ports {
        if cancel.is_cancelled() {
            tasks.abort_all();
            return Err(Error::Cancelled);
        }
        let permit = semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::other("scanner semaphore closed"))?;
        let socket = SocketAddr::new(address, port);
        tasks.spawn(async move {
            let _permit = permit;
            let start = Instant::now();
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(socket)).await {
                Ok(Ok(mut stream)) => {
                    let latency = start.elapsed();
                    let mut buffer = [0u8; 128];
                    let banner = match tokio::time::timeout(
                        Duration::from_millis(280),
                        stream.read(&mut buffer),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => banner_line(&buffer[..n]),
                        _ => None,
                    };
                    Some(PortHit {
                        port,
                        latency,
                        banner,
                    })
                }
                _ => None,
            }
        });
        // Pacing keeps the scan from becoming a burst.
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let mut done = 0u32;
    let mut hits = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if cancel.is_cancelled() {
            tasks.abort_all();
            return Err(Error::Cancelled);
        }
        done += 1;
        if let Some(ctx) = progress {
            ctx.progress(done.min(total), total);
        }
        if let Ok(Some(hit)) = joined {
            hits.push(hit);
        }
    }
    hits.sort_by_key(|hit| hit.port);
    Ok(hits)
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 => "imap",
        161 | 162 => "snmp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        514 => "syslog",
        587 => "submission",
        631 => "ipp",
        636 => "ldaps",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        2049 => "nfs",
        2375 | 2376 => "docker",
        3000 => "dev-http",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        5601 => "kibana",
        5900 | 5901 => "vnc",
        5985 | 5986 => "winrm",
        6379 => "redis",
        6443 => "k8s-api",
        8000 | 8008 => "http-alt",
        8080 | 8081 => "http-proxy",
        8443 => "https-alt",
        8888 => "jupyter",
        9000 => "http-alt",
        9090 => "prometheus",
        9200 | 9300 => "elasticsearch",
        27017 => "mongodb",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_port_specs() {
        let ports = parse_ports("22, 80,443, 8000-8002", 100).unwrap();
        assert_eq!(ports, vec![22, 80, 443, 8000, 8001, 8002]);
        assert!(parse_ports("100-50", 100).is_err());
        assert!(parse_ports("  ", 100).is_err());
        assert!(parse_ports("0-5000", 100).is_err());
    }

    #[test]
    fn maps_common_services() {
        assert_eq!(service_name(443), "https");
        assert_eq!(service_name(6379), "redis");
        assert_eq!(service_name(64999), "unknown");
    }
}
