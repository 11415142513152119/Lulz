//! TLS handshake and certificate inspection. The handshake still completes with
//! untrusted chains so the platform can *report* on them, but the captured chain
//! is independently checked against the Mozilla root store and the result is
//! preserved in the summary. Revocation is reported only from a stapled OCSP
//! response; online OCSP/CRL fetching is not performed. This module is
//! inspection-only and must never be used for authenticated transport.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};

use crate::core::{Error, Result};

#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub serial: String,
    pub signature_algorithm: String,
    pub sans: Vec<String>,
    pub sha256: String,
    pub self_signed: bool,
    /// OCSP responder URLs advertised by the Authority Information Access extension.
    pub ocsp_urls: Vec<String>,
    /// CRL distribution point URLs advertised by the certificate.
    pub crl_urls: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TlsSummary {
    pub host: String,
    pub protocol: String,
    pub cipher: String,
    pub chain: Vec<CertInfo>,
    /// Whether the presented chain verified against the bundled roots for the
    /// requested server name.
    pub trusted: bool,
    /// Verification failure text when `trusted` is false.
    pub trust_error: Option<String>,
    /// Whether the server attached an OCSP response during the handshake.
    pub ocsp_stapled: bool,
    /// Top-level OCSP response status, parsed without claiming certificate
    /// revocation validation.
    pub ocsp_status: String,
}

#[derive(Debug)]
struct CapturingVerifier {
    chain: Arc<Mutex<Vec<Vec<u8>>>>,
    trust: Arc<dyn ServerCertVerifier>,
    trust_error: Arc<Mutex<Option<String>>>,
    ocsp: Arc<Mutex<Vec<u8>>>,
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut chain) = self.chain.lock() {
            chain.clear();
            chain.push(end_entity.as_ref().to_vec());
            for cert in intermediates {
                chain.push(cert.as_ref().to_vec());
            }
        }
        if let Ok(mut ocsp) = self.ocsp.lock() {
            ocsp.clear();
            ocsp.extend_from_slice(ocsp_response);
        }
        let outcome = self.trust.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Ok(mut error) = self.trust_error.lock() {
            *error = outcome.err().map(|err| err.to_string());
        }
        // Inspection stays available even for an untrusted chain; the summary
        // records the verification failure rather than hiding the connection.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Performs a TLS handshake over an established socket and returns the stream
/// plus a summary of the negotiated parameters and presented certificate chain.
pub fn handshake(
    host: &str,
    mut socket: std::net::TcpStream,
    timeout: Duration,
) -> Result<(
    StreamOwned<ClientConnection, std::net::TcpStream>,
    TlsSummary,
)> {
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| Error::Tls(format!("could not set read timeout: {err}")))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| Error::Tls(format!("could not set write timeout: {err}")))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let trust_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let ocsp_capture: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let trust = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|err| Error::Tls(format!("could not build trust verifier: {err}")))?;

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Tls(format!("TLS version setup failed: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CapturingVerifier {
            chain: Arc::clone(&captured),
            trust,
            trust_error: Arc::clone(&trust_error),
            ocsp: Arc::clone(&ocsp_capture),
            schemes,
        }))
        .with_no_client_auth();

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|err| Error::Tls(format!("invalid server name `{host}`: {err}")))?;
    let mut connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| Error::Tls(format!("TLS client setup failed: {err}")))?;

    if let Err(err) = connection.complete_io(&mut socket) {
        return Err(Error::Tls(format!("handshake with {host} failed: {err}")));
    }

    let protocol = connection
        .protocol_version()
        .map(|version| format!("{version:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()))
        .unwrap_or_else(|| "unknown".to_string());

    let chain_bytes: Vec<Vec<u8>> = captured
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let chain: Vec<CertInfo> = chain_bytes
        .iter()
        .map(|der| parse_certificate(der))
        .collect();
    let trust_error = trust_error.lock().ok().and_then(|guard| guard.clone());
    let ocsp_bytes = ocsp_capture
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let ocsp_status = ocsp_response_status(&ocsp_bytes);

    let summary = TlsSummary {
        host: host.to_string(),
        protocol,
        cipher,
        chain,
        trusted: trust_error.is_none(),
        trust_error,
        ocsp_stapled: !ocsp_bytes.is_empty(),
        ocsp_status,
    };
    Ok((StreamOwned::new(connection, socket), summary))
}

/// Performs an authenticated TLS handshake for application traffic (API calls).
///
/// Unlike `handshake`, which deliberately completes even for an untrusted chain
/// so the certificate can be reported, this path fails when the server chain
/// does not validate against the bundled Mozilla roots for `host`.
pub fn handshake_authenticated(
    host: &str,
    mut socket: std::net::TcpStream,
    timeout: Duration,
) -> Result<StreamOwned<ClientConnection, std::net::TcpStream>> {
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| Error::Tls(format!("could not set read timeout: {err}")))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| Error::Tls(format!("could not set write timeout: {err}")))?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Tls(format!("TLS version setup failed: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|err| Error::Tls(format!("invalid server name `{host}`: {err}")))?;
    let mut connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| Error::Tls(format!("TLS client setup failed: {err}")))?;
    if let Err(err) = connection.complete_io(&mut socket) {
        return Err(Error::Tls(format!(
            "authenticated TLS handshake with {host} failed: {err}"
        )));
    }
    Ok(StreamOwned::new(connection, socket))
}

/// Connects and inspects a host's certificate chain without sending application
/// data, dialling an address the scope service already authorized.
pub fn inspect_host_pinned(
    host: &str,
    port: u16,
    addresses: &[std::net::IpAddr],
    timeout: Duration,
) -> Result<TlsSummary> {
    use std::net::ToSocketAddrs;

    let address = match addresses.first() {
        Some(ip) => std::net::SocketAddr::new(*ip, port),
        None => (host, port)
            .to_socket_addrs()
            .map_err(|err| Error::Net(format!("could not resolve `{host}`: {err}")))?
            .next()
            .ok_or_else(|| Error::Net(format!("`{host}` resolved to no addresses")))?,
    };
    let socket = std::net::TcpStream::connect_timeout(&address, timeout)
        .map_err(|err| Error::Net(format!("could not connect to {host}:{port}: {err}")))?;
    let (_stream, summary) = handshake(host, socket, timeout)?;
    Ok(summary)
}

/// Reads the outer OCSPResponse status without claiming that the embedded
/// certificate status or responder signature was validated.
fn ocsp_response_status(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "no stapled OCSP response".to_string();
    }
    if bytes[0] != 0x30 {
        return "malformed stapled OCSP response".to_string();
    }
    let Some((sequence_length, sequence_header)) = der_length(bytes, 1) else {
        return "malformed stapled OCSP response".to_string();
    };
    if sequence_length > bytes.len().saturating_sub(sequence_header) {
        return "malformed stapled OCSP response".to_string();
    }
    let body = &bytes[sequence_header..sequence_header + sequence_length];
    if body.first() != Some(&0x0a) {
        return "malformed stapled OCSP status".to_string();
    }
    let Some((status_length, status_header)) = der_length(body, 1) else {
        return "malformed stapled OCSP status".to_string();
    };
    if status_length != 1 || status_header >= body.len() {
        return "malformed stapled OCSP status".to_string();
    }
    match body[status_header] {
        0 => "successful · certificate status not evaluated offline".to_string(),
        1 => "malformed request".to_string(),
        2 => "internal error".to_string(),
        3 => "try later".to_string(),
        5 => "signature required".to_string(),
        6 => "unauthorized".to_string(),
        other => format!("unknown status {other}"),
    }
}

/// Decodes a bounded DER length at `offset`, returning `(length, content_start)`.
fn der_length(data: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *data.get(offset)?;
    if first < 0x80 {
        return Some((first as usize, offset + 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || offset + 1 + count > data.len() {
        return None;
    }
    let mut length = 0usize;
    for index in 0..count {
        length = (length << 8) | data[offset + 1 + index] as usize;
    }
    if length > 16 * 1024 * 1024 {
        return None;
    }
    Some((length, offset + 1 + count))
}

fn parse_certificate(der: &[u8]) -> CertInfo {
    let mut info = CertInfo {
        sha256: hex::encode(Sha256::digest(der)),
        ..CertInfo::default()
    };

    let parsed = match x509_parser::parse_x509_certificate(der) {
        Ok((_, cert)) => cert,
        Err(err) => {
            info.subject = format!("<unparsed certificate: {err}>");
            return info;
        }
    };

    info.subject = parsed.subject().to_string();
    info.issuer = parsed.issuer().to_string();
    info.self_signed = info.subject == info.issuer;
    info.serial = hex::encode(parsed.raw_serial());
    info.signature_algorithm = parsed.signature_algorithm.algorithm.to_id_string();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let not_before = parsed.validity().not_before.timestamp();
    let not_after = parsed.validity().not_after.timestamp();
    info.not_before = format_epoch(not_before);
    info.not_after = format_epoch(not_after);
    info.days_remaining = (not_after - now) / 86_400;

    for extension in parsed.extensions() {
        match extension.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    match name {
                        x509_parser::extensions::GeneralName::DNSName(dns) => {
                            info.sans.push((*dns).to_string())
                        }
                        x509_parser::extensions::GeneralName::IPAddress(ip) => {
                            info.sans.push(format_ip_bytes(ip))
                        }
                        _ => {}
                    }
                }
            }
            x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(aia) => {
                for description in aia.iter() {
                    if description.access_method
                        == x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                    {
                        if let x509_parser::extensions::GeneralName::URI(uri) =
                            description.access_location
                        {
                            info.ocsp_urls.push(uri.to_string());
                        }
                    }
                }
            }
            x509_parser::extensions::ParsedExtension::CRLDistributionPoints(points) => {
                for point in &points.points {
                    if let Some(x509_parser::extensions::DistributionPointName::FullName(names)) =
                        &point.distribution_point
                    {
                        for name in names {
                            if let x509_parser::extensions::GeneralName::URI(uri) = name {
                                info.crl_urls.push(uri.to_string());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    info
}

fn format_ip_bytes(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
        16 => {
            let mut text = String::new();
            for chunk in 0..8 {
                if chunk > 0 {
                    text.push(':');
                }
                text.push_str(&format!(
                    "{:x}",
                    u16::from_be_bytes([bytes[chunk * 2], bytes[chunk * 2 + 1]])
                ));
            }
            text
        }
        _ => "<invalid ip>".to_string(),
    }
}

fn format_epoch(seconds: i64) -> String {
    match chrono::DateTime::from_timestamp(seconds, 0) {
        Some(time) => time.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        None => format!("epoch {seconds}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ip_sans() {
        assert_eq!(format_ip_bytes(&[127, 0, 0, 1]), "127.0.0.1");
        assert_eq!(
            format_ip_bytes(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            "0:0:0:0:0:0:0:1"
        );
    }

    #[test]
    fn reads_outer_ocsp_status_without_overclaiming() {
        assert!(ocsp_response_status(&[]).contains("no stapled"));
        assert!(ocsp_response_status(&[0x30, 0x03, 0x0a, 0x01, 0x00]).contains("successful"));
        assert!(ocsp_response_status(&[0x30, 0x03, 0x0a, 0x01, 0x03]).contains("try later"));
        assert!(ocsp_response_status(&[0x30, 0x02, 0x0a, 0x01]).contains("malformed"));
    }

    #[test]
    fn rejects_der_lengths_that_exceed_the_buffer() {
        assert_eq!(der_length(&[0x82, 0xff, 0xff], 0), Some((65_535, 3)));
        assert_eq!(der_length(&[0x85], 0), None);
        assert_eq!(der_length(&[0x30], 1), None);
    }

    #[test]
    fn reports_unparsed_certificates_without_panicking() {
        let info = parse_certificate(&[0x30, 0x00]);
        assert!(info.subject.contains("unparsed") || info.subject.is_empty());
    }
}
