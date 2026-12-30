//! Authenticode trust inspection for local PE files.
//!
//! The module calls WinVerifyTrust with UI, revocation and network retrieval
//! disabled. It reports whether Windows trusts the signature; it does not
//! install certificates, open the file for writing, or execute it.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::core::{Error, Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::fmt_bytes;

static SIGNATURE_PARAMS: [ParamSpec; 1] = [ParamSpec {
    key: "path",
    label: "Executable path",
    kind: ParamKind::Text,
    default: "C:\\Windows\\System32\\notepad.exe",
    help: "Local PE file whose Authenticode signature is checked. No network or file execution.",
}];

static SIGNATURE_META: ModuleMeta = ModuleMeta {
    id: "system.signature",
    name: "Authenticode signature",
    category: Category::System,
    summary: "Checks a local PE signature with WinVerifyTrust (offline policy, no revocation fetch) and hashes the file.",
    params: &SIGNATURE_PARAMS,
};

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    file_path: *const u16,
    file_handle: isize,
    known_subject: *mut c_void,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    policy_callback_data: *mut c_void,
    sip_client_data: *mut c_void,
    ui_choice: u32,
    revocation_checks: u32,
    union_choice: u32,
    union_data: *mut c_void,
    state_action: u32,
    state_data: isize,
    url_reference: *mut u16,
    provider_flags: u32,
    ui_context: u32,
    signature_settings: *mut c_void,
}

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: isize, action: *mut Guid, data: *mut c_void) -> i32;
}

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

fn wide_path(path: &Path) -> Vec<u16> {
    OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn verify(path: &Path) -> u32 {
    let wide = wide_path(path);
    let mut file_info = WinTrustFileInfo {
        cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
        file_path: wide.as_ptr(),
        file_handle: 0,
        known_subject: std::ptr::null_mut(),
    };
    let mut data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        policy_callback_data: std::ptr::null_mut(),
        sip_client_data: std::ptr::null_mut(),
        ui_choice: WTD_UI_NONE,
        revocation_checks: WTD_REVOKE_NONE,
        union_choice: WTD_CHOICE_FILE,
        union_data: &mut file_info as *mut WinTrustFileInfo as *mut c_void,
        state_action: WTD_STATEACTION_VERIFY,
        state_data: 0,
        url_reference: std::ptr::null_mut(),
        provider_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ui_context: 0,
        signature_settings: std::ptr::null_mut(),
    };
    let status = unsafe {
        WinVerifyTrust(
            0,
            &WINTRUST_ACTION_GENERIC_VERIFY_V2 as *const Guid as *mut Guid,
            &mut data as *mut WinTrustData as *mut c_void,
        )
    } as u32;
    data.state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            0,
            &WINTRUST_ACTION_GENERIC_VERIFY_V2 as *const Guid as *mut Guid,
            &mut data as *mut WinTrustData as *mut c_void,
        );
    }
    status
}

#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    catalog_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        creation: u32,
        flags: u32,
        template: isize,
    ) -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

#[link(name = "wintrust")]
extern "system" {
    fn CryptCATAdminAcquireContext2(
        admin: *mut isize,
        subsystem: *const Guid,
        hash_algorithm: *const u16,
        strong_hash_policy: *const c_void,
        flags: u32,
    ) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(
        admin: isize,
        file: isize,
        hash_size: *mut u32,
        hash: *mut u8,
        flags: u32,
    ) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(
        admin: isize,
        hash: *const u8,
        hash_size: u32,
        flags: u32,
        previous: *mut isize,
    ) -> isize;
    fn CryptCATCatalogInfoFromContext(catalog: isize, info: *mut CatalogInfo, flags: u32) -> i32;
    fn CryptCATAdminReleaseCatalogContext(admin: isize, catalog: isize, flags: u32) -> i32;
    fn CryptCATAdminReleaseContext(admin: isize, flags: u32) -> i32;
}

const INVALID_HANDLE_VALUE: isize = -1;

fn catalog_file(path: &Path) -> Option<PathBuf> {
    let wide = wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x8000_0000,
            0x0000_0001,
            std::ptr::null_mut(),
            3,
            0x0000_0080,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let algorithm: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let mut admin: isize = 0;
    let acquired = unsafe {
        CryptCATAdminAcquireContext2(
            &mut admin,
            std::ptr::null(),
            algorithm.as_ptr(),
            std::ptr::null(),
            0,
        )
    } != 0;
    if !acquired {
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    let mut hash = [0u8; 128];
    let mut hash_size = hash.len() as u32;
    let hashed = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut hash_size, hash.as_mut_ptr(), 0)
    } != 0;
    unsafe {
        CloseHandle(handle);
    }
    if !hashed {
        unsafe {
            CryptCATAdminReleaseContext(admin, 0);
        }
        return None;
    }
    let catalog = unsafe {
        CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), hash_size, 0, std::ptr::null_mut())
    };
    if catalog == 0 {
        unsafe {
            CryptCATAdminReleaseContext(admin, 0);
        }
        return None;
    }
    let mut info: CatalogInfo = unsafe { std::mem::zeroed() };
    info.cb_struct = std::mem::size_of::<CatalogInfo>() as u32;
    let got = unsafe { CryptCATCatalogInfoFromContext(catalog, &mut info, 0) } != 0;
    let result = if got {
        let end = info
            .catalog_file
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(info.catalog_file.len());
        let text = String::from_utf16_lossy(&info.catalog_file[..end]);
        if text.is_empty() {
            None
        } else {
            Some(PathBuf::from(text))
        }
    } else {
        None
    };
    unsafe {
        CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
        CryptCATAdminReleaseContext(admin, 0);
    }
    result
}

fn status_label(code: u32) -> (&'static str, bool, bool) {
    match code {
        0 => ("trusted signature", true, true),
        0x800B_0100 => ("no embedded signature", false, false),
        0x800B_0101 => ("signing certificate expired", true, false),
        0x800B_0109 => ("untrusted root or chain", true, false),
        0x800B_010A => ("incomplete certificate chain", true, false),
        0x800B_010C => ("certificate revoked", true, false),
        0x800B_010E => ("revocation status unknown", true, false),
        0x800B_0110 => ("certificate is not valid for code signing", true, false),
        0x800B_0111 => ("certificate explicitly distrusted", true, false),
        0x8009_6010 => ("bad digest / file modified after signing", true, false),
        _ => ("signature verdict unavailable", false, false),
    }
}

fn hash_file(path: &Path, ctx: &ModuleContext) -> Result<(String, u64)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)
        .map_err(|err| Error::other(format!("could not open the file for hashing: {err}")))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        ctx.check()?;
        let read = file
            .read(&mut buffer)
            .map_err(|err| Error::other(format!("read failed: {err}")))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total.saturating_add(read as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

pub struct Authenticode;

#[async_trait]
impl Module for Authenticode {
    fn meta(&self) -> &'static ModuleMeta {
        &SIGNATURE_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let path = Path::new(params.str("path")?);
        if !path.is_file() {
            return Err(Error::bad("path", "path is not an existing regular file"));
        }
        let metadata = std::fs::metadata(path)
            .map_err(|err| Error::other(format!("could not read metadata: {err}")))?;
        let mut out = ModuleOutput::new();
        out.push(Finding::info(
            "file",
            format!("{} · {}", path.display(), fmt_bytes(metadata.len())),
        ));
        if let Ok(modified) = metadata.modified() {
            out.push(Finding::info("modified", crate::utils::fmt_time(modified)));
        }

        let mut code = verify(path);
        let mut catalog_used: Option<PathBuf> = None;
        if code == 0x800B_0100 {
            if let Some(catalog) = catalog_file(path) {
                let catalog_code = verify(&catalog);
                let (_, _, catalog_trusted) = status_label(catalog_code);
                if catalog_trusted {
                    code = 0;
                    catalog_used = Some(catalog);
                }
            }
        }
        let (embedded_label, signed, trusted) = status_label(code);
        let label = if catalog_used.is_some() {
            "trusted system catalog signature"
        } else {
            embedded_label
        };
        let code_text = if catalog_used.is_some() {
            "catalog".to_string()
        } else {
            format!("0x{code:08X}")
        };
        if trusted {
            out.push(Finding::ok("authenticode", label));
        } else if signed {
            out.push(Finding::high("authenticode", label));
        } else {
            out.push(Finding::warn("authenticode", label));
        }
        if let Some(catalog) = catalog_used.as_ref() {
            out.push(Finding::info("catalog", catalog.display().to_string()));
        }
        out.push(Finding::info("status code", code_text.clone()));
        out.note(
            "offline trust policy: revocation is not fetched; signer identity is not extracted",
        );

        let (hash, hashed) = hash_file(path, ctx)?;
        if hashed != metadata.len() {
            out.push(Finding::warn(
                "hash",
                format!(
                    "read {hashed} bytes but metadata reports {}",
                    metadata.len()
                ),
            ));
        }
        out.push(Finding::info("sha256", hash.clone()));

        Ok(out.with_data(json!({
            "path": path.display().to_string(),
            "size": metadata.len(),
            "sha256": hash,
            "status": label,
            "status_code": code_text,
            "signed": signed || catalog_used.is_some(),
            "trusted": trusted,
            "catalog": catalog_used.as_ref().map(|catalog| catalog.display().to_string()),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_known_trust_results() {
        assert!(status_label(0).2);
        assert!(!status_label(0x800B_0100).1);
        assert!(!status_label(0x800B_0100).2);
        assert!(status_label(0x8009_6010).1);
        assert!(!status_label(0x8000_0001).1);
    }

    #[test]
    fn wide_path_is_nul_terminated() {
        let wide = wide_path(Path::new("C:\\Windows\\notepad.exe"));
        assert_eq!(wide.last(), Some(&0));
        assert!(wide.len() > 20);
    }
}
