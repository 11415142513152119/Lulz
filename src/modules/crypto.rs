//! Cryptography module: digests, encodings and HMAC-SHA256.

use async_trait::async_trait;
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::{ascii_preview, truncate};

const OPERATIONS: [&str; 11] = [
    "sha256",
    "sha512",
    "sha1",
    "md5",
    "blake3",
    "hmac-sha256",
    "base64-encode",
    "base64-decode",
    "hex-encode",
    "hex-decode",
    "url-encode",
];

static TOOLKIT_PARAMS: [ParamSpec; 3] = [
    ParamSpec {
        key: "operation",
        label: "Operation",
        kind: ParamKind::Choice(&OPERATIONS),
        default: "sha256",
        help: "Digest, encoding or HMAC operation to perform.",
    },
    ParamSpec {
        key: "input",
        label: "Input text",
        kind: ParamKind::Multiline,
        default: "",
        help: "Text to process; leave empty to read the file path below.",
    },
    ParamSpec {
        key: "key",
        label: "HMAC key",
        kind: ParamKind::Text,
        default: "",
        help: "Key used by hmac-sha256 only.",
    },
];

static TOOLKIT_META: ModuleMeta = ModuleMeta {
    id: "crypto.toolkit",
    name: "Crypto toolkit",
    category: Category::Cryptography,
    summary: "SHA-2/SHA-1/MD5/BLAKE3 digests, HMAC-SHA256, base64/hex/URL encoding.",
    params: &TOOLKIT_PARAMS,
};

pub struct CryptoToolkit;

#[async_trait]
impl Module for CryptoToolkit {
    fn meta(&self) -> &'static ModuleMeta {
        &TOOLKIT_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let operation = params.str("operation")?.to_ascii_lowercase();
        let input_bytes: Vec<u8> = match params.opt("input") {
            Some(text) => text.as_bytes().to_vec(),
            None => {
                let path = params.str("file")?;
                std::fs::read(path)
                    .map_err(|err| Error::other(format!("could not read `{path}`: {err}")))?
            }
        };
        if input_bytes.is_empty() {
            return Err(Error::bad("input", "input is empty"));
        }

        let mut out = ModuleOutput::new();
        out.push(Finding::info("operation", operation.clone()));
        out.push(Finding::info(
            "input",
            format!("{} bytes", input_bytes.len()),
        ));

        let result = match operation.as_str() {
            "sha256" => format!("{:x}", Sha256::digest(&input_bytes)),
            "sha512" => format!("{:x}", sha2::Sha512::digest(&input_bytes)),
            "sha1" => format!("{:x}", sha1::Sha1::digest(&input_bytes)),
            "md5" => format!("{:x}", md5::Md5::digest(&input_bytes)),
            "blake3" => blake3::hash(&input_bytes).to_hex().to_string(),
            "hmac-sha256" => {
                let key = params
                    .opt("key")
                    .ok_or_else(|| Error::bad("key", "hmac-sha256 requires a key"))?;
                hex::encode(hmac_sha256(key.as_bytes(), &input_bytes))
            }
            "base64-encode" => base64::engine::general_purpose::STANDARD.encode(&input_bytes),
            "base64-decode" => {
                let text = String::from_utf8_lossy(&input_bytes).trim().to_string();
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(text.as_bytes())
                    .or_else(|_| {
                        base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.as_bytes())
                    })
                    .map_err(|err| Error::Crypto(format!("base64 decode failed: {err}")))?;
                render_bytes(&decoded)
            }
            "hex-encode" => hex::encode(&input_bytes),
            "hex-decode" => {
                let text: String = String::from_utf8_lossy(&input_bytes)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let decoded = hex::decode(text)
                    .map_err(|err| Error::Crypto(format!("hex decode failed: {err}")))?;
                render_bytes(&decoded)
            }
            "url-encode" => url_encode(&String::from_utf8_lossy(&input_bytes)),
            "url-decode" => url_decode(&String::from_utf8_lossy(&input_bytes))
                .map_err(|err| Error::Crypto(err.brief()))?,
            other => {
                return Err(Error::bad(
                    "operation",
                    format!("`{other}` is not a supported operation"),
                ))
            }
        };

        out.push(Finding::info("result", truncate(&result, 400)));
        if operation == "md5" || operation == "sha1" {
            out.note("md5/sha1 are legacy digests; do not rely on them for integrity decisions");
        }

        Ok(out.with_data(json!({
            "operation": operation,
            "input_bytes": input_bytes.len(),
            "result": result,
        })))
    }
}

/// HMAC-SHA256 (RFC 2104) built on the sha2 digest.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut normalized = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        normalized[..32].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let mut result = [0u8; 32];
    result.copy_from_slice(&outer.finalize());
    result
}

fn render_bytes(bytes: &[u8]) -> String {
    match String::from_utf8(bytes.to_vec()) {
        Ok(text) if !text.chars().any(|c| c == '\u{0}') => text,
        _ => format!(
            "{} (preview: {})",
            hex::encode(bytes),
            ascii_preview(bytes, 48)
        ),
    }
}

fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn url_decode(text: &str) -> Result<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(Error::Crypto("truncated percent escape".to_string()));
                }
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .map_err(|_| Error::Crypto("invalid percent escape".to_string()))?;
                let value = u8::from_str_radix(hex, 16)
                    .map_err(|_| Error::Crypto(format!("invalid escape `%{hex}`")))?;
                out.push(value);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        let digest = format!("{:x}", Sha256::digest(b"abc"));
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        // key "Jefe", data "what do ya want for nothing?"
        let tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(tag),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn url_round_trips() {
        let encoded = url_encode("a b&c/d?é");
        assert!(encoded.starts_with("a%20b%26c%2Fd%3F"));
        assert_eq!(url_decode(&encoded).unwrap(), "a b&c/d?é");
        assert!(url_decode("%zz").is_err());
        assert!(url_decode("%2").is_err());
    }

    #[test]
    fn base64_round_trips() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"lulz?");
        assert_eq!(encoded, "bHVsej8=");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert_eq!(decoded, b"lulz?");
    }
}
