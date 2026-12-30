//! Token modules: JSON Web Token inspection and TOTP verification.
//!
//! Both operate on values you hold. Nothing is replayed against a service: JWT
//! signatures are checked locally with a supplied secret, and TOTP codes are
//! computed/verified locally with a supplied shared secret.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde_json::json;
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};

// ---------------------------------------------------------------------------
// HMAC (manual, so the token support adds no new crate)
// ---------------------------------------------------------------------------

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha1::digest(key);
        block[..20].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    let mut outer = Sha1::new();
    let inner_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
    inner.update(&inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    outer.update(&outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block.copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hmac_sha384(key: &[u8], message: &[u8]) -> [u8; 48] {
    let mut block = [0u8; 128];
    if key.len() > 128 {
        let digest = Sha384::digest(key);
        block[..48].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
    let mut inner = Sha384::new();
    inner.update(&inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha384::new();
    outer.update(&outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut block = [0u8; 128];
    if key.len() > 128 {
        let digest = Sha512::digest(key);
        block.copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
    let mut inner = Sha512::new();
    inner.update(&inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(&outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

fn decode_url_base64(text: &str) -> Option<Vec<u8>> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    engine
        .decode(text)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(text))
        .ok()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// crypto.jwt
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
}

enum VerificationKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec { point: Vec<u8>, curve: Curve },
}

const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_OID: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

fn der_item(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(offset)?;
    let first = *data.get(offset + 1)? as usize;
    let (length, header) = if first & 0x80 == 0 {
        (first, 2)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 3 {
            return None;
        }
        let mut length = 0usize;
        for index in 0..count {
            length = (length << 8) | *data.get(offset + 2 + index)? as usize;
        }
        (length, 2 + count)
    };
    let start = offset.checked_add(header)?;
    let end = start.checked_add(length)?;
    Some((tag, data.get(start..end)?, end))
}

fn rsa_sequence(data: &[u8]) -> Option<VerificationKey> {
    let (first_tag, modulus, next) = der_item(data, 0)?;
    let (second_tag, exponent, _) = der_item(data, next)?;
    if first_tag != 0x02 || second_tag != 0x02 {
        return None;
    }
    let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
    let exponent = exponent.strip_prefix(&[0]).unwrap_or(exponent);
    if modulus.is_empty() || exponent.is_empty() {
        return None;
    }
    Some(VerificationKey::Rsa {
        n: modulus.to_vec(),
        e: exponent.to_vec(),
    })
}

/// Parses a PEM or raw DER public key: RSA SPKI, PKCS#1 or EC SPKI.
fn parse_public_key(text: &str) -> Option<VerificationKey> {
    let der = if text.contains("-----BEGIN") {
        let body: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("-----"))
            .collect::<String>();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .ok()?
    } else {
        text.as_bytes().to_vec()
    };
    let (tag, outer, _) = der_item(&der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (first_tag, first, next) = der_item(outer, 0)?;
    if first_tag == 0x30 {
        let (oid_tag, oid, after_oid) = der_item(first, 0)?;
        if oid_tag != 0x06 {
            return None;
        }
        if oid == RSA_OID {
            let (bits_tag, bits, _) = der_item(outer, next)?;
            let bits = bits.strip_prefix(&[0])?;
            if bits_tag != 0x03 {
                return None;
            }
            let (sequence_tag, sequence, _) = der_item(bits, 0)?;
            if sequence_tag != 0x30 {
                return None;
            }
            return rsa_sequence(sequence);
        }
        if oid == EC_OID {
            let (curve_tag, curve_oid, _) = der_item(first, after_oid)?;
            let curve = if curve_tag == 0x06 && curve_oid == P256_OID {
                Curve::P256
            } else if curve_tag == 0x06 && curve_oid == P384_OID {
                Curve::P384
            } else {
                return None;
            };
            let (bits_tag, bits, _) = der_item(outer, next)?;
            if bits_tag != 0x03 {
                return None;
            }
            let point = bits.strip_prefix(&[0])?;
            if point.len() < 2 {
                return None;
            }
            return Some(VerificationKey::Ec {
                point: point.to_vec(),
                curve,
            });
        }
        return None;
    }
    if first_tag == 0x02 {
        return rsa_sequence(outer);
    }
    None
}

fn verify_asymmetric(
    algorithm: &str,
    key: &VerificationKey,
    input: &[u8],
    signature_bytes: &[u8],
) -> std::result::Result<(), String> {
    match (algorithm, key) {
        ("RS256", VerificationKey::Rsa { n, e }) => rsa_verify(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            n,
            e,
            input,
            signature_bytes,
        ),
        ("RS384", VerificationKey::Rsa { n, e }) => rsa_verify(
            &signature::RSA_PKCS1_2048_8192_SHA384,
            n,
            e,
            input,
            signature_bytes,
        ),
        ("RS512", VerificationKey::Rsa { n, e }) => rsa_verify(
            &signature::RSA_PKCS1_2048_8192_SHA512,
            n,
            e,
            input,
            signature_bytes,
        ),
        ("PS256", VerificationKey::Rsa { n, e }) => rsa_verify(
            &signature::RSA_PSS_2048_8192_SHA256,
            n,
            e,
            input,
            signature_bytes,
        ),
        ("PS384", VerificationKey::Rsa { n, e }) => rsa_verify(
            &signature::RSA_PSS_2048_8192_SHA384,
            n,
            e,
            input,
            signature_bytes,
        ),
        ("PS512", VerificationKey::Rsa { n, e }) => rsa_verify(
            &signature::RSA_PSS_2048_8192_SHA512,
            n,
            e,
            input,
            signature_bytes,
        ),
        (
            "ES256",
            VerificationKey::Ec {
                point,
                curve: Curve::P256,
            },
        ) => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
            .verify(input, signature_bytes)
            .map_err(|_| "ES256 signature does not match the public key".to_string()),
        (
            "ES384",
            VerificationKey::Ec {
                point,
                curve: Curve::P384,
            },
        ) => UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
            .verify(input, signature_bytes)
            .map_err(|_| "ES384 signature does not match the public key".to_string()),
        (_, VerificationKey::Rsa { .. }) => Err(format!("{algorithm} is not an RSA algorithm")),
        (_, VerificationKey::Ec { .. }) => Err(format!("{algorithm} is not an ECDSA algorithm")),
    }
}

fn rsa_verify(
    algorithm: &'static signature::RsaParameters,
    n: &[u8],
    e: &[u8],
    input: &[u8],
    signature_bytes: &[u8],
) -> std::result::Result<(), String> {
    RsaPublicKeyComponents { n, e }
        .verify(algorithm, input, signature_bytes)
        .map_err(|_| "RSA signature does not match the public key".to_string())
}

static JWT_PARAMS: [ParamSpec; 3] = [
    ParamSpec {
        key: "token",
        label: "Token",
        kind: ParamKind::Multiline,
        default: "",
        help: "Paste the compact token. Nothing is sent anywhere.",
    },
    ParamSpec {
        key: "secret",
        label: "HMAC secret",
        kind: ParamKind::Text,
        default: "",
        help: "Optional HMAC secret; verifies HS256/HS384/HS512 locally.",
    },
    ParamSpec {
        key: "key",
        label: "Public key",
        kind: ParamKind::Multiline,
        default: "",
        help: "Optional PEM or DER RSA/EC public key for RS/PS/ES verification.",
    },
];

static JWT_META: ModuleMeta = ModuleMeta {
    id: "crypto.jwt",
    name: "JWT inspection",
    category: Category::Cryptography,
    summary: "Decodes a JWT, checks claims and timestamps, and verifies HS, RS, PS or ES signatures with a supplied key.",
    params: &JWT_PARAMS,
};

pub struct JwtInspector;

#[async_trait]
impl Module for JwtInspector {
    fn meta(&self) -> &'static ModuleMeta {
        &JWT_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let raw = params.str("token")?;
        let secret = params.opt("secret");
        let public_key = params.opt("key");
        let token: String = raw.lines().map(str::trim).collect::<Vec<_>>().join("");
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(Error::bad(
                "token",
                format!("expected 3 dot-separated segments, found {}", parts.len()),
            ));
        }

        let header_bytes = decode_url_base64(parts[0])
            .ok_or_else(|| Error::bad("token", "header is not valid base64url"))?;
        let payload_bytes = decode_url_base64(parts[1])
            .ok_or_else(|| Error::bad("token", "payload is not valid base64url"))?;
        let signature_bytes = decode_url_base64(parts[2]).unwrap_or_default();

        let header: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|err| Error::bad("token", format!("header is not JSON: {err}")))?;
        let payload: serde_json::Value =
            serde_json::from_slice(&payload_bytes).unwrap_or_else(|_| serde_json::json!({}));
        let payload_is_json = payload.is_object();

        let mut out = ModuleOutput::new();
        let algorithm = header
            .get("alg")
            .and_then(|value| value.as_str())
            .unwrap_or("missing")
            .to_string();
        let token_type = header
            .get("typ")
            .and_then(|value| value.as_str())
            .unwrap_or("unset")
            .to_string();

        out.push(Finding::info("algorithm", algorithm.clone()));
        out.push(Finding::info("type", token_type));
        if let Some(kid) = header.get("kid").and_then(|value| value.as_str()) {
            out.push(Finding::info("key id", kid.to_string()));
        }

        match algorithm.as_str() {
            "none" => out.push(Finding::high(
                "algorithm",
                "`alg: none` means the token is unsigned; such tokens must be rejected by servers",
            )),
            "HS256" | "HS384" | "HS512" => {
                out.push(Finding::ok("algorithm", "symmetric HMAC signature"))
            }
            "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "PS256" => out.push(Finding::warn(
                "algorithm",
                if public_key.is_some() {
                    "asymmetric signature; the supplied public key will be used"
                } else {
                    "asymmetric signature: no public key was supplied, so it was not verified"
                },
            )),
            "missing" => out.push(Finding::high("algorithm", "header has no `alg` field")),
            other => out.push(Finding::warn(
                "algorithm",
                format!("`{other}` is not a recognised JOSE algorithm"),
            )),
        }

        if !payload_is_json {
            out.push(Finding::warn(
                "payload",
                "payload did not decode as a JSON object",
            ));
        }

        let now = now_secs();
        let mut expired = false;
        let mut claims: Vec<(String, String)> = Vec::new();
        for key in ["iss", "aud", "sub", "jti", "scope", "typ"] {
            if let Some(value) = payload.get(key) {
                let text = match value {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                claims.push((key.to_string(), text));
            }
        }
        for (key, value) in claims.iter() {
            out.push(Finding::info(
                key.clone(),
                crate::utils::truncate(value, 90),
            ));
        }

        if let Some(exp) = payload.get("exp").and_then(|value| value.as_u64()) {
            let remaining = exp as i64 - now as i64;
            if remaining <= 0 {
                expired = true;
                out.push(Finding::high(
                    "expiry",
                    format!("expired {} ago", human_duration(-remaining)),
                ));
            } else {
                out.push(Finding::ok(
                    "expiry",
                    format!("valid for another {}", human_duration(remaining)),
                ));
            }
        } else {
            out.push(Finding::warn(
                "expiry",
                "no `exp` claim: the token never expires",
            ));
        }

        if let Some(iat) = payload.get("iat").and_then(|value| value.as_u64()) {
            if iat > now + 120 {
                out.push(Finding::warn(
                    "issued",
                    format!(
                        "`iat` is {} in the future",
                        human_duration((iat - now) as i64)
                    ),
                ));
            } else {
                out.push(Finding::info(
                    "issued",
                    format!("{} ago", human_duration(now as i64 - iat as i64)),
                ));
            }
        }
        if let Some(nbf) = payload.get("nbf").and_then(|value| value.as_u64()) {
            if nbf > now {
                out.push(Finding::warn(
                    "not before",
                    format!(
                        "not valid for another {}",
                        human_duration((nbf - now) as i64)
                    ),
                ));
            }
        }

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let mut signature_state = "not checked".to_string();
        let mut signature_verified = false;

        if algorithm == "none" {
            signature_state = "unsigned token (alg none)".to_string();
            out.push(Finding::warn(
                "signature",
                "the token declares alg none; nothing was verified",
            ));
        } else if let Some(secret) = secret {
            let expected = match algorithm.as_str() {
                "HS256" => Some(hmac_sha256(secret.as_bytes(), signing_input.as_bytes()).to_vec()),
                "HS384" => Some(hmac_sha384(secret.as_bytes(), signing_input.as_bytes()).to_vec()),
                "HS512" => Some(hmac_sha512(secret.as_bytes(), signing_input.as_bytes()).to_vec()),
                _ => None,
            };
            match expected {
                Some(expected) => {
                    if constant_time_eq(&expected, &signature_bytes) {
                        signature_verified = true;
                        signature_state = format!("valid {algorithm} signature");
                        out.push(Finding::ok("signature", signature_state.clone()));
                    } else {
                        signature_state =
                            format!("{algorithm} signature does not match the supplied secret");
                        out.push(Finding::high("signature", signature_state.clone()));
                    }
                }
                None => out.push(Finding::warn(
                    "signature",
                    "an HMAC secret was supplied, but this is not an HS algorithm",
                )),
            }
        }

        if let Some(key_text) = public_key {
            if matches!(
                algorithm.as_str(),
                "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384"
            ) {
                match parse_public_key(key_text) {
                    Some(key) => match verify_asymmetric(
                        &algorithm,
                        &key,
                        signing_input.as_bytes(),
                        &signature_bytes,
                    ) {
                        Ok(()) => {
                            signature_verified = true;
                            signature_state = format!("valid {algorithm} signature");
                            out.push(Finding::ok("signature", signature_state.clone()));
                        }
                        Err(reason) => {
                            signature_state = reason.clone();
                            out.push(Finding::high("signature", reason));
                        }
                    },
                    None => {
                        signature_state = "public key could not be parsed".to_string();
                        out.push(Finding::high(
                            "signature",
                            "public key is not a supported RSA or EC PEM/DER key",
                        ));
                    }
                }
            }
        }

        if !signature_verified && signature_state == "not checked" && !signature_bytes.is_empty() {
            signature_state = format!("{} bytes present, not verified", signature_bytes.len());
            out.push(Finding::info("signature", signature_state.clone()));
        } else if signature_bytes.is_empty() && algorithm != "none" {
            out.push(Finding::high("signature", "signature segment is empty"));
        }

        Ok(out.with_data(json!({
            "algorithm": algorithm,
            "expired": expired,
            "signature": signature_state,
        "verified": signature_verified,
            "header": header,
            "claims": payload,
        })))
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

fn human_duration(seconds: i64) -> String {
    let seconds = seconds.max(0);
    if seconds >= 86_400 {
        format!("{} day(s)", seconds / 86_400)
    } else if seconds >= 3_600 {
        format!("{} hour(s)", seconds / 3_600)
    } else if seconds >= 60 {
        format!("{} minute(s)", seconds / 60)
    } else {
        format!("{seconds} second(s)")
    }
}

// ---------------------------------------------------------------------------
// crypto.totp
// ---------------------------------------------------------------------------

static TOTP_PARAMS: [ParamSpec; 6] = [
    ParamSpec {
        key: "secret",
        label: "Secret or otpauth URI",
        kind: ParamKind::Text,
        default: "",
        help: "Your own base32 secret, or a pasted otpauth://totp/... enrolment URI.",
    },
    ParamSpec {
        key: "at",
        label: "Unix time",
        kind: ParamKind::Number,
        default: "",
        help: "Optional; empty uses the current time.",
    },
    ParamSpec {
        key: "code",
        label: "Code to verify",
        kind: ParamKind::Text,
        default: "",
        help: "Optional; checks a submitted code against the window.",
    },
    ParamSpec {
        key: "digits",
        label: "Digits",
        kind: ParamKind::Choice(&["6", "8"]),
        default: "6",
        help: "RFC 6238 default is 6 digits.",
    },
    ParamSpec {
        key: "algorithm",
        label: "Algorithm",
        kind: ParamKind::Choice(&["auto", "SHA1", "SHA256", "SHA512"]),
        default: "auto",
        help: "Used for a bare secret; an otpauth URI supplies its own algorithm.",
    },
    ParamSpec {
        key: "period",
        label: "Period (s)",
        kind: ParamKind::Number,
        default: "30",
        help: "Used for a bare secret; an otpauth URI supplies its own period.",
    },
];

static TOTP_META: ModuleMeta = ModuleMeta {
    id: "crypto.totp",
    name: "TOTP check",
    category: Category::Cryptography,
    summary: "Computes the current time-based one-time password and verifies a submitted code with a small clock window.",
    params: &TOTP_PARAMS,
};

pub struct TotpCheck;

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let cleaned: Vec<u8> = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-' && *ch != '=')
        .map(|ch| ch.to_ascii_uppercase() as u8)
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in cleaned {
        let value = ALPHABET.iter().position(|candidate| *candidate == byte)? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Debug)]
struct OtpAuth {
    secret: String,
    digits: u32,
    period: u64,
    algorithm: TotpAlgorithm,
    issuer: Option<String>,
    account: Option<String>,
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_otpauth(raw: &str) -> std::result::Result<OtpAuth, String> {
    let trimmed = raw.trim();
    if !trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        return Err("not an otpauth:// URI".to_string());
    }
    let rest = &trimmed["otpauth://".len()..];
    let slash = rest
        .find('/')
        .ok_or_else(|| "otpauth URI has no label".to_string())?;
    if !rest[..slash].eq_ignore_ascii_case("totp") {
        return Err("only otpauth://totp/ URIs are supported".to_string());
    }
    let tail = &rest[slash + 1..];
    let (label, query) = tail.split_once('?').unwrap_or((tail, ""));
    let mut secret: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm: Option<TotpAlgorithm> = None;
    let mut digits: Option<u32> = None;
    let mut period: Option<u64> = None;
    for pair in query.split('&').filter(|part| !part.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value);
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(value),
            "issuer" => {
                if !value.trim().is_empty() {
                    issuer = Some(value.trim().to_string());
                }
            }
            "algorithm" => {
                algorithm = Some(TotpAlgorithm::parse(&value).ok_or_else(|| {
                    "otpauth algorithm must be SHA1, SHA256 or SHA512".to_string()
                })?);
            }
            "digits" => {
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| "otpauth digits must be numeric".to_string())?;
                if !(6..=8).contains(&parsed) {
                    return Err("otpauth digits must be between 6 and 8".to_string());
                }
                digits = Some(parsed);
            }
            "period" => {
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| "otpauth period must be numeric".to_string())?;
                if !(1..=3600).contains(&parsed) {
                    return Err("otpauth period must be 1-3600 seconds".to_string());
                }
                period = Some(parsed);
            }
            _ => {}
        }
    }
    let secret = secret
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| "otpauth URI has no secret".to_string())?;
    let label = percent_decode(label);
    let (label_issuer, account) = match label.split_once(':') {
        Some((issuer, account)) => (
            Some(issuer.trim().to_string()).filter(|value| !value.is_empty()),
            account.trim().to_string(),
        ),
        None => (None, label.trim().to_string()),
    };
    Ok(OtpAuth {
        secret,
        digits: digits.unwrap_or(6),
        period: period.unwrap_or(30),
        algorithm: algorithm.unwrap_or(TotpAlgorithm::Sha1),
        issuer: issuer.or(label_issuer),
        account: Some(account).filter(|value| !value.is_empty()),
    })
}

fn hotp(key: &[u8], counter: u64, digits: u32, algorithm: TotpAlgorithm) -> String {
    let digest = match algorithm {
        TotpAlgorithm::Sha1 => hmac_sha1(key, &counter.to_be_bytes()).to_vec(),
        TotpAlgorithm::Sha256 => hmac_sha256(key, &counter.to_be_bytes()).to_vec(),
        TotpAlgorithm::Sha512 => hmac_sha512(key, &counter.to_be_bytes()).to_vec(),
    };
    let offset = (digest[digest.len() - 1] & 0x0F) as usize;
    let binary = ((digest[offset] as u32 & 0x7F) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    let modulo = 10u32.pow(digits.clamp(6, 8));
    format!("{:0width$}", binary % modulo, width = digits as usize)
}

#[async_trait]
impl Module for TotpCheck {
    fn meta(&self) -> &'static ModuleMeta {
        &TOTP_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let raw_secret = params.str("secret")?;
        let uri = if raw_secret
            .trim()
            .to_ascii_lowercase()
            .starts_with("otpauth://")
        {
            Some(parse_otpauth(raw_secret).map_err(|message| Error::bad("secret", message))?)
        } else {
            None
        };
        let secret = uri
            .as_ref()
            .map(|uri| uri.secret.as_str())
            .unwrap_or(raw_secret);
        let algorithm = match uri.as_ref().map(|uri| uri.algorithm) {
            Some(algorithm) => algorithm,
            None => {
                let chosen = params.opt("algorithm").unwrap_or("auto");
                if chosen.eq_ignore_ascii_case("auto") {
                    TotpAlgorithm::Sha1
                } else {
                    TotpAlgorithm::parse(chosen).ok_or_else(|| {
                        Error::bad("algorithm", "choose auto, SHA1, SHA256 or SHA512")
                    })?
                }
            }
        };
        let uri_digits = uri.as_ref().map(|uri| uri.digits);
        let uri_period = uri.as_ref().map(|uri| uri.period);
        let key = base32_decode(secret)
            .ok_or_else(|| Error::bad("secret", "secret is not valid base32"))?;
        let digits = params
            .opt("digits")
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(6)
            .clamp(6, 8);
        let digits = uri_digits.unwrap_or(digits);
        let at = params
            .opt("at")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or_else(now_secs);
        let period = uri_period.unwrap_or_else(|| {
            params
                .opt("period")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(30)
        });
        if !(1..=3600).contains(&period) {
            return Err(Error::bad("period", "period must be 1-3600 seconds"));
        }

        let counter = at / period;
        let remaining = period - (at % period);
        let code = hotp(&key, counter, digits, algorithm);

        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "source",
            if uri.is_some() {
                "otpauth URI"
            } else {
                "base32 secret"
            },
        ));
        out.push(Finding::info("algorithm", algorithm.label()));
        if let Some(uri) = uri.as_ref() {
            if let Some(issuer) = uri.issuer.as_ref() {
                out.push(Finding::info("issuer", issuer.clone()));
            }
            if let Some(account) = uri.account.as_ref() {
                out.push(Finding::info("account", account.clone()));
            }
        }
        out.push(Finding::info("secret bytes", key.len().to_string()));
        out.push(Finding::info("counter", counter.to_string()));
        out.push(Finding::ok("code", code.clone()));
        out.push(Finding::info(
            "period",
            format!("{period}s · {remaining}s until the next step"),
        ));

        let mut matched_step: Option<i64> = None;
        if let Some(submitted) = params.opt("code") {
            let submitted: String = submitted.chars().filter(|ch| ch.is_ascii_digit()).collect();
            for offset in -1i64..=1 {
                let step = counter as i64 + offset;
                if step < 0 {
                    continue;
                }
                if hotp(&key, step as u64, digits, algorithm) == submitted {
                    matched_step = Some(offset);
                    break;
                }
            }
            match matched_step {
                Some(offset) => out.push(Finding::ok(
                    "verification",
                    format!("code matches at step offset {offset:+}"),
                )),
                None => out.push(Finding::high(
                    "verification",
                    "code does not match within one step either side",
                )),
            }
        }

        Ok(out.with_data(json!({
            "counter": counter,
            "digits": digits,
        "period": period,
        "algorithm": algorithm.label(),
        "issuer": uri.as_ref().and_then(|uri| uri.issuer.as_ref()),
        "account": uri.as_ref().and_then(|uri| uri.account.as_ref()),
            "code": code,
            "seconds_remaining": remaining,
            "matched": matched_step,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha512_matches_rfc4231() {
        let mac = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
hex::encode(mac),
"164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
);
    }

    #[test]
    fn parses_otpauth_enrolment_uri() {
        let uri = "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60";
        let parsed = parse_otpauth(uri).unwrap();
        assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);
        assert_eq!(parsed.issuer.as_deref(), Some("Example"));
        assert_eq!(parsed.account.as_deref(), Some("alice@example.com"));
        assert!(parse_otpauth("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse_otpauth("otpauth://totp/x?algorithm=SHA256").is_err());
        assert!(parse_otpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9").is_err());
    }

    #[test]
    fn totp_matches_rfc6238_sha256_sha512() {
        let sha256_key = b"12345678901234567890123456789012";
        assert_eq!(
            hotp(sha256_key, 59 / 30, 8, TotpAlgorithm::Sha256),
            "46119246"
        );
        let sha512_key = b"1234567890123456789012345678901234567890123456789012345678901234";
        assert_eq!(
            hotp(sha512_key, 59 / 30, 8, TotpAlgorithm::Sha512),
            "90693936"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231() {
        // RFC 4231 test case 2.
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_sha1_matches_rfc2202() {
        let mac = hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(hex::encode(mac), "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
    }

    #[test]
    fn base32_round_trips_rfc_vector() {
        let decoded = base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(decoded, b"12345678901234567890");
        assert!(base32_decode("1111").is_none());
        assert!(base32_decode("   ").is_none());
    }

    #[test]
    fn totp_matches_rfc6238_vectors() {
        let key = b"12345678901234567890";
        assert_eq!(hotp(key, 59 / 30, 8, TotpAlgorithm::Sha1), "94287082");
        assert_eq!(
            hotp(key, 1111111109 / 30, 8, TotpAlgorithm::Sha1),
            "07081804"
        );
        assert_eq!(
            hotp(key, 20000000000 / 30, 8, TotpAlgorithm::Sha1),
            "65353130"
        );
        assert_eq!(hotp(key, 59 / 30, 6, TotpAlgorithm::Sha1), "287082");
    }

    #[test]
    fn constant_time_comparison() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn decodes_base64url_segments() {
        assert_eq!(
            decode_url_base64("eyJhbGciOiJIUzI1NiJ9").unwrap(),
            br#"{"alg":"HS256"}"#.to_vec()
        );
        assert!(decode_url_base64("!!!").is_none());
    }

    #[test]
    fn human_durations_read_naturally() {
        assert_eq!(human_duration(45), "45 second(s)");
        assert_eq!(human_duration(120), "2 minute(s)");
        assert_eq!(human_duration(7200), "2 hour(s)");
        assert_eq!(human_duration(-5), "0 second(s)");
    }
}

#[cfg(test)]
mod asymmetric_tests {
    use super::*;

    const RSA_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsBB8cA+fISR9m5WbE7Iv
054t80dPV7yUIYEwfmS6uZ/bgYMbtuK8J2izJYDQxmriSIsQuWBZ1nCnBxgSF1o8
AhrPKR2hMHJgzsJd+4UngNz07NsIXnuw/BbQ/2QfcleSo8uPPdee3PzkAnUuqW4O
pt0tchwEY0WRkNZ7Evi3piT4XAz+aO7MWJfiSf2CkGrY4742Drlc4pYlttoIBt84
9Uq1dLgorf8Up425uRjMrsXBl9KijzOgcBtTQoZAaSlpUEzggEMIjWq5xL8fTpjF
y/FfGd3gacA49aIm1nbEW3Mv3Xna8HFh/ncaro5HiCnAXKsg8ZWdfM8lOjpyZgPC
0QIDAQAB
-----END PUBLIC KEY-----";
    const SIGNING_INPUT: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmaXh0dXJlIiwiaXNzIjoibHVsei10ZXN0IiwiZXhwIjo0MTAyNDQ0ODAwfQ";
    const SIGNATURE: &str = "fZN06kNzR5eC7xs1zh-nAH5N7MC9AmpvJOukHeqWnI6D0sGA6Drh-wC8pZ4Ep9gmsrW8c4LihkVHQX7NWK0x4_oNWE8OzJhT4ldYaVEXJrMq4KxAjzTZ43ndoVERye3EfvTktAxI6KRrO3nyXd43-EaE1W29QlX-KyBv0fexephaZFHkJiIfXtoVFcZrHHaQuuVChFvgHJ4Xvh_VtkbgtsiGV8Am6wzdAT6m1RArZUoVL-kRjN4xbgq2TFJgwRvro2FiuYqLnBwVLrMtRaivL0QdS6vbD8t0fedtlAe2NbMgplsrpGSPjOPcYiVBjBb7kfsXGQQntyO29AANB7MZLw";

    #[test]
    fn verifies_rs256_with_pem_key() {
        let key = parse_public_key(RSA_PUBLIC_KEY).expect("RSA SPKI");
        let signature = decode_url_base64(SIGNATURE).expect("signature");
        assert!(verify_asymmetric("RS256", &key, SIGNING_INPUT.as_bytes(), &signature).is_ok());
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(verify_asymmetric("RS256", &key, SIGNING_INPUT.as_bytes(), &tampered).is_err());
    }

    #[test]
    fn rejects_wrong_key_type() {
        let key = parse_public_key(RSA_PUBLIC_KEY).expect("RSA SPKI");
        let signature = decode_url_base64(SIGNATURE).expect("signature");
        assert!(verify_asymmetric("ES256", &key, SIGNING_INPUT.as_bytes(), &signature).is_err());
    }

    #[test]
    fn computes_hs384() {
        let digest = hmac_sha384(b"secret", b"message");
        assert_eq!(digest.len(), 48);
        assert_ne!(digest, [0u8; 48]);
    }
}
