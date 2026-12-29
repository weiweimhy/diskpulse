use std::path::Path;

use serde::{Deserialize, Serialize};

/// Verification state of a Windows PE Authenticode digital signature (strictly offline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Embedded or Windows Catalog Authenticode signature passed offline trust verification.
    Verified,
    /// A signature certificate was found, but offline trust verification did not succeed
    /// (e.g. untrusted root, expired cert, or modified binary).
    SignedUntrusted,
    /// No embedded or catalog Authenticode signature is present on the file.
    Unsigned,
    /// File could not be inspected (inaccessible, non-PE extension, or unsupported platform).
    Error,
}

/// Offline Authenticode signature inspection result for an associated PE binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticodeInfo {
    pub target_path: String,
    pub status: SignatureStatus,
    /// Subject simple display name from the signing certificate (e.g. `"Microsoft Corporation"`).
    pub signer: Option<String>,
    /// Issuer simple display name from the signing certificate (e.g. `"Microsoft Windows Production PCA 2011"`).
    pub issuer: Option<String>,
    /// `true` when the signature was resolved through Windows System Catalogs (`.cat`) rather than
    /// embedded inside the PE file.
    #[serde(default)]
    pub is_catalog_signed: bool,
    /// Raw Win32 `WinVerifyTrust` HRESULT/status code when verification did not return `0`.
    #[serde(default)]
    pub trust_error_code: Option<u32>,
}

impl AuthenticodeInfo {
    /// Returns a compact, human- and AI-payload-friendly signer label matching Spec 02 §3.1
    /// (`"Microsoft Corporation"`, `"Acme Corp (untrusted)"`, `"unsigned"`, or `"unknown"`).
    pub fn signer_label(&self) -> String {
        match self.status {
            SignatureStatus::Verified => self
                .signer
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "verified".to_string()),
            SignatureStatus::SignedUntrusted => match self.signer.as_deref().map(str::trim) {
                Some(s) if !s.is_empty() => format!("{s} (untrusted)"),
                _ => "untrusted".to_string(),
            },
            SignatureStatus::Unsigned => "unsigned".to_string(),
            SignatureStatus::Error => "unknown".to_string(),
        }
    }
}

/// Pluggable Authenticode signature verifier trait so Layer 2 profiling remains deterministically
/// testable without touching real disk binaries.
pub trait SignatureVerifier {
    fn verify_file(&self, path: &Path) -> AuthenticodeInfo;
}

/// Offline Windows Authenticode verifier powered by Win32 `WinVerifyTrust`, `CryptQueryObject`,
/// and `CryptCATAdmin*` (strictly `WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL`, zero network
/// I/O, and strictly restricted to PE executable extensions so user documents are never read).
#[derive(Debug, Default, Clone, Copy)]
pub struct WinAuthenticodeVerifier;

impl SignatureVerifier for WinAuthenticodeVerifier {
    fn verify_file(&self, path: &Path) -> AuthenticodeInfo {
        verify_authenticode_offline(path)
    }
}

/// No-op signature verifier that reports `Unsigned` without touching the filesystem.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSignatureVerifier;

impl SignatureVerifier for NoopSignatureVerifier {
    fn verify_file(&self, path: &Path) -> AuthenticodeInfo {
        AuthenticodeInfo {
            target_path: path.to_string_lossy().into_owned(),
            status: SignatureStatus::Unsigned,
            signer: None,
            issuer: None,
            is_catalog_signed: false,
            trust_error_code: None,
        }
    }
}

/// Returns `true` if `path` has a Windows PE / installer executable extension permitted for
/// Authenticode metadata verification.
pub fn is_authenticode_target_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    ext.eq_ignore_ascii_case("exe")
        || ext.eq_ignore_ascii_case("dll")
        || ext.eq_ignore_ascii_case("sys")
        || ext.eq_ignore_ascii_case("msi")
        || ext.eq_ignore_ascii_case("ocx")
        || ext.eq_ignore_ascii_case("cpl")
        || ext.eq_ignore_ascii_case("scr")
}

/// Verifies a Windows PE binary's Authenticode signature strictly offline (no network CRL/OCSP).
///
/// Privacy invariant: refuses non-executable extensions immediately so user documents are never
/// opened or read.
pub fn verify_authenticode_offline(path: &Path) -> AuthenticodeInfo {
    let target_path = path.to_string_lossy().into_owned();
    if !is_authenticode_target_extension(path) {
        return AuthenticodeInfo {
            target_path,
            status: SignatureStatus::Error,
            signer: None,
            issuer: None,
            is_catalog_signed: false,
            trust_error_code: None,
        };
    }

    #[cfg(windows)]
    {
        win_authenticode::verify_file_windows(path, target_path)
    }
    #[cfg(not(windows))]
    {
        AuthenticodeInfo {
            target_path,
            status: SignatureStatus::Error,
            signer: None,
            issuer: None,
            is_catalog_signed: false,
            trust_error_code: None,
        }
    }
}

#[cfg(windows)]
mod win_authenticode {
    use std::ffi::c_void;
    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE,
        TRUST_E_SUBJECT_FORM_UNKNOWN,
    };
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
        CryptCATAdminCalcHashFromFileHandle, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, BCRYPT_SHA256_ALGORITHM, CERT_CONTEXT,
        CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_CONTENT_TYPE_FLAGS, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
        CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileSizeEx, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    /// Upper bound on PE file size eligible for full-file Windows Catalog hashing (64 MiB).
    /// Windows inbox/driver catalog-signed binaries are well below this limit; skipping huge
    /// multi-GB unsigned installers prevents synchronous double-pass SHA-256 + SHA-1 UI stalls.
    const MAX_CATALOG_HASH_FILE_BYTES: i64 = 64 * 1024 * 1024;

    use super::{AuthenticodeInfo, SignatureStatus};

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && self.0 != HANDLE::default() {
                // SAFETY: Handle was opened via `CreateFileW` and is closed once.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedCertStore(HCERTSTORE);
    impl Drop for OwnedCertStore {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Store was returned by `CryptQueryObject`.
                unsafe {
                    let _ = CertCloseStore(Some(self.0), 0);
                }
            }
        }
    }

    struct OwnedCryptMsg(*mut c_void);
    impl Drop for OwnedCryptMsg {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Message handle was returned by `CryptQueryObject`.
                unsafe {
                    let _ = CryptMsgClose(Some(self.0));
                }
            }
        }
    }

    struct OwnedCertContext(*const CERT_CONTEXT);
    impl Drop for OwnedCertContext {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Certificate context was returned by `CertFindCertificateInStore`.
                unsafe {
                    let _ = CertFreeCertificateContext(Some(self.0));
                }
            }
        }
    }

    struct OwnedCatAdmin(isize);
    impl Drop for OwnedCatAdmin {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: Context acquired via `CryptCATAdminAcquireContext(2)`.
                unsafe {
                    let _ = CryptCATAdminReleaseContext(self.0, 0);
                }
            }
        }
    }

    struct OwnedCatInfo {
        admin: isize,
        info: isize,
    }
    impl Drop for OwnedCatInfo {
        fn drop(&mut self) {
            if self.admin != 0 && self.info != 0 {
                // SAFETY: Catalog info context acquired via `CryptCATAdminEnumCatalogFromHash`.
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(self.admin, self.info, 0);
                }
            }
        }
    }

    pub(super) fn verify_file_windows(path: &Path, target_path: String) -> AuthenticodeInfo {
        if !path.is_file() {
            return AuthenticodeInfo {
                target_path,
                status: SignatureStatus::Error,
                signer: None,
                issuer: None,
                is_catalog_signed: false,
                trust_error_code: None,
            };
        }

        let wide_path = to_wide_null(path);

        // 1. Attempt embedded Authenticode verification strictly offline.
        let embedded_status = verify_embedded_wintrust(&wide_path);
        let embedded_names = extract_pkcs7_signer_names(&wide_path);

        if embedded_status == 0 {
            let (signer, issuer) = embedded_names.unwrap_or((None, None));
            return AuthenticodeInfo {
                target_path,
                status: SignatureStatus::Verified,
                signer,
                issuer,
                is_catalog_signed: false,
                trust_error_code: None,
            };
        }

        let is_no_sig = embedded_status == TRUST_E_NOSIGNATURE.0
            || embedded_status == TRUST_E_SUBJECT_FORM_UNKNOWN.0;

        // If an embedded certificate exists but trust verification failed, report SignedUntrusted.
        if !is_no_sig {
            if let Some((signer, issuer)) = embedded_names {
                if signer.is_some() {
                    return AuthenticodeInfo {
                        target_path,
                        status: SignatureStatus::SignedUntrusted,
                        signer,
                        issuer,
                        is_catalog_signed: false,
                        trust_error_code: Some(embedded_status as u32),
                    };
                }
            }
        }

        // 2. Fallback to Windows System Catalog verification (covers Windows inbox binaries such as
        //    `notepad.exe`, `cmd.exe`, `kernel32.dll`, and driver packages).
        if let Some(catalog_info) = verify_via_system_catalog(&wide_path, &target_path) {
            return catalog_info;
        }

        // 3. No embedded or catalog signature found.
        if is_no_sig {
            AuthenticodeInfo {
                target_path,
                status: SignatureStatus::Unsigned,
                signer: None,
                issuer: None,
                is_catalog_signed: false,
                trust_error_code: Some(embedded_status as u32),
            }
        } else {
            AuthenticodeInfo {
                target_path,
                status: SignatureStatus::Error,
                signer: None,
                issuer: None,
                is_catalog_signed: false,
                trust_error_code: Some(embedded_status as u32),
            }
        }
    }

    fn verify_embedded_wintrust(wide_path: &[u16]) -> i32 {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide_path.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut trust_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: All pointers in `trust_data` and `file_info` remain live across both WinVerifyTrust calls.
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                std::ptr::from_mut(&mut trust_data).cast::<c_void>(),
            )
        };

        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: Releases WinTrust state allocated by `WTD_STATEACTION_VERIFY`.
        unsafe {
            let _ = WinVerifyTrust(
                HWND::default(),
                &mut action,
                std::ptr::from_mut(&mut trust_data).cast::<c_void>(),
            );
        }

        status
    }

    fn verify_via_system_catalog(wide_path: &[u16], target_path: &str) -> Option<AuthenticodeInfo> {
        // Open target executable read-only with full sharing so running processes are never blocked.
        // SAFETY: `wide_path` is NUL-terminated UTF-16.
        let raw_handle = unsafe {
            CreateFileW(
                PCWSTR(wide_path.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .ok()?;
        if raw_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let file_handle = OwnedHandle(raw_handle);

        // Guard against multi-GB unsigned binaries causing synchronous double-pass disk hashing.
        let mut file_size: i64 = 0;
        // SAFETY: `file_handle.0` is a valid open file handle and `file_size` is valid output storage.
        let size_ok = unsafe { GetFileSizeEx(file_handle.0, &mut file_size) }.is_ok();
        if !size_ok || file_size <= 0 || file_size > MAX_CATALOG_HASH_FILE_BYTES {
            return None;
        }

        // Try SHA-256 catalog context first (modern Windows 10/11), falling back to legacy SHA-1.
        if let Some(info) = probe_catalog_with_sha256(file_handle.0, wide_path, target_path) {
            return Some(info);
        }
        probe_catalog_legacy(file_handle.0, wide_path, target_path)
    }

    fn probe_catalog_with_sha256(
        file_handle: HANDLE,
        wide_path: &[u16],
        target_path: &str,
    ) -> Option<AuthenticodeInfo> {
        let mut admin_raw: isize = 0;
        // SAFETY: `DRIVER_ACTION_VERIFY` and `BCRYPT_SHA256_ALGORITHM` are static valid Win32 constants.
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &mut admin_raw,
                Some(&DRIVER_ACTION_VERIFY),
                BCRYPT_SHA256_ALGORITHM,
                None,
                Some(0),
            )
        };
        if acquired.is_err() || admin_raw == 0 {
            return None;
        }
        let admin = OwnedCatAdmin(admin_raw);

        let mut hash_len = 0u32;
        // SAFETY: Querying hash buffer size with `None` buffer is documented Win32 usage.
        let _ = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(admin.0, file_handle, &mut hash_len, None, Some(0))
        };
        if hash_len == 0 || hash_len > 128 {
            return None;
        }
        let mut hash = vec![0u8; hash_len as usize];
        // SAFETY: `hash` has length `hash_len`.
        let hashed = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin.0,
                file_handle,
                &mut hash_len,
                Some(hash.as_mut_ptr()),
                Some(0),
            )
        };
        if hashed.is_err() {
            return None;
        }
        hash.truncate(hash_len as usize);

        verify_catalog_hash(admin.0, file_handle, wide_path, target_path, &hash)
    }

    fn probe_catalog_legacy(
        file_handle: HANDLE,
        wide_path: &[u16],
        target_path: &str,
    ) -> Option<AuthenticodeInfo> {
        let mut admin_raw: isize = 0;
        // SAFETY: Acquiring legacy catalog admin context.
        let acquired = unsafe {
            CryptCATAdminAcquireContext(&mut admin_raw, Some(&DRIVER_ACTION_VERIFY), Some(0))
        };
        if acquired.is_err() || admin_raw == 0 {
            return None;
        }
        let admin = OwnedCatAdmin(admin_raw);

        let mut hash_len = 0u32;
        // SAFETY: Querying legacy hash buffer length.
        let _ = unsafe {
            CryptCATAdminCalcHashFromFileHandle(file_handle, &mut hash_len, None, Some(0))
        };
        if hash_len == 0 || hash_len > 128 {
            return None;
        }
        let mut hash = vec![0u8; hash_len as usize];
        // SAFETY: `hash` has length `hash_len`.
        let hashed = unsafe {
            CryptCATAdminCalcHashFromFileHandle(
                file_handle,
                &mut hash_len,
                Some(hash.as_mut_ptr()),
                Some(0),
            )
        };
        if !hashed.as_bool() {
            return None;
        }
        hash.truncate(hash_len as usize);

        verify_catalog_hash(admin.0, file_handle, wide_path, target_path, &hash)
    }

    fn verify_catalog_hash(
        admin: isize,
        file_handle: HANDLE,
        wide_path: &[u16],
        target_path: &str,
        hash: &[u8],
    ) -> Option<AuthenticodeInfo> {
        // SAFETY: `hash` slice is valid for `hash.len()`.
        let cat_handle = unsafe { CryptCATAdminEnumCatalogFromHash(admin, hash, Some(0), None) };
        if cat_handle == 0 {
            return None;
        }
        let _cat_guard = OwnedCatInfo {
            admin,
            info: cat_handle,
        };

        let mut cat_info = CATALOG_INFO {
            cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        // SAFETY: `cat_info` is properly sized with `cbStruct`.
        let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_handle, &mut cat_info, 0) };
        if got_info.is_err() {
            return None;
        }

        let cat_path_len = cat_info
            .wszCatalogFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(cat_info.wszCatalogFile.len());
        if cat_path_len == 0 {
            return None;
        }
        let mut cat_wide = cat_info.wszCatalogFile[..cat_path_len].to_vec();
        cat_wide.push(0);

        let member_tag_str = encode_hex_upper(hash);
        let member_tag_wide: Vec<u16> = member_tag_str
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hash_mut = hash.to_vec();
        let mut wt_cat = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: PCWSTR(cat_wide.as_ptr()),
            pcwszMemberTag: PCWSTR(member_tag_wide.as_ptr()),
            pcwszMemberFilePath: PCWSTR(wide_path.as_ptr()),
            hMemberFile: file_handle,
            pbCalculatedFileHash: hash_mut.as_mut_ptr(),
            cbCalculatedFileHash: hash_mut.len() as u32,
            hCatAdmin: admin,
            ..Default::default()
        };

        let mut trust_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 {
                pCatalog: &mut wt_cat,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: All pointers in `wt_cat` and `trust_data` remain live across both calls.
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                std::ptr::from_mut(&mut trust_data).cast::<c_void>(),
            )
        };
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: Closes WinTrust state handle.
        unsafe {
            let _ = WinVerifyTrust(
                HWND::default(),
                &mut action,
                std::ptr::from_mut(&mut trust_data).cast::<c_void>(),
            );
        }

        let (signer, issuer) = extract_pkcs7_signer_names(&cat_wide).unwrap_or((None, None));
        let sig_status = if status == 0 {
            SignatureStatus::Verified
        } else if signer.is_some() {
            SignatureStatus::SignedUntrusted
        } else {
            return None;
        };

        Some(AuthenticodeInfo {
            target_path: target_path.to_string(),
            status: sig_status,
            signer,
            issuer,
            is_catalog_signed: true,
            trust_error_code: if status == 0 {
                None
            } else {
                Some(status as u32)
            },
        })
    }

    fn extract_pkcs7_signer_names(wide_path: &[u16]) -> Option<(Option<String>, Option<String>)> {
        let mut store = HCERTSTORE::default();
        let mut msg: *mut c_void = std::ptr::null_mut();

        // SAFETY: `wide_path` is NUL-terminated UTF-16; `store` and `msg` are output handles.
        let ok = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide_path.as_ptr().cast::<c_void>(),
                CERT_QUERY_CONTENT_TYPE_FLAGS(
                    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED.0
                        | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED.0,
                ),
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                None,
                None,
                None,
                Some(&mut store),
                Some(&mut msg),
                None,
            )
        };
        if ok.is_err() || store.is_invalid() || msg.is_null() {
            if !store.is_invalid() {
                unsafe {
                    let _ = CertCloseStore(Some(store), 0);
                }
            }
            if !msg.is_null() {
                unsafe {
                    let _ = CryptMsgClose(Some(msg));
                }
            }
            return None;
        }
        let store_guard = OwnedCertStore(store);
        let msg_guard = OwnedCryptMsg(msg);

        let mut signer_info_size = 0u32;
        // SAFETY: First call queries required buffer size for `CMSG_SIGNER_INFO`.
        let res = unsafe {
            CryptMsgGetParam(
                msg_guard.0,
                CMSG_SIGNER_INFO_PARAM,
                0,
                None,
                &mut signer_info_size,
            )
        };
        if res.is_err() || signer_info_size == 0 || signer_info_size > 1_048_576 {
            return None;
        }

        // Allocate 8-byte aligned storage so casting to `&CMSG_SIGNER_INFO` never violates alignment.
        let word_len = (signer_info_size as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; word_len];
        let mut out_size = signer_info_size;
        // SAFETY: `buf` has capacity `>= signer_info_size` bytes and 8-byte alignment.
        let res = unsafe {
            CryptMsgGetParam(
                msg_guard.0,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut out_size,
            )
        };
        if res.is_err() || (out_size as usize) < std::mem::size_of::<CMSG_SIGNER_INFO>() {
            return None;
        }

        // SAFETY: `buf` is 8-byte aligned and holds a Win32-populated `CMSG_SIGNER_INFO` struct.
        let signer_info = unsafe { &*(buf.as_ptr().cast::<CMSG_SIGNER_INFO>()) };
        let cert_info = CERT_INFO {
            Issuer: signer_info.Issuer,
            SerialNumber: signer_info.SerialNumber,
            ..Default::default()
        };

        // SAFETY: Looks up the signer certificate inside `store_guard.0`.
        let cert_ptr = unsafe {
            CertFindCertificateInStore(
                store_guard.0,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                Some(std::ptr::from_ref(&cert_info).cast::<c_void>()),
                None,
            )
        };
        if cert_ptr.is_null() {
            return None;
        }
        let cert_guard = OwnedCertContext(cert_ptr);

        let subject = query_cert_simple_name(cert_guard.0, 0);
        let issuer = query_cert_simple_name(cert_guard.0, CERT_NAME_ISSUER_FLAG);
        Some((subject, issuer))
    }

    fn query_cert_simple_name(cert: *const CERT_CONTEXT, flags: u32) -> Option<String> {
        // SAFETY: Queries required UTF-16 character count (including NUL).
        let len =
            unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, None) };
        if len <= 1 || len > 4096 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` has capacity `len`.
        let written = unsafe {
            CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                None,
                Some(&mut buf),
            )
        };
        if written <= 1 {
            return None;
        }
        let end = (written as usize - 1).min(buf.len());
        let text = String::from_utf16_lossy(&buf[..end]).trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    fn encode_hex_upper(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
        out
    }

    fn to_wide_null(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_executable_extensions_for_privacy() {
        assert!(is_authenticode_target_extension(Path::new(
            r"C:\App\foo.exe"
        )));
        assert!(is_authenticode_target_extension(Path::new(
            r"C:\App\bar.DLL"
        )));
        assert!(!is_authenticode_target_extension(Path::new(
            r"C:\Users\Alice\notes.txt"
        )));
        assert!(!is_authenticode_target_extension(Path::new(
            r"C:\Users\Alice\secrets.json"
        )));

        let res = verify_authenticode_offline(Path::new(r"C:\Users\Alice\private.docx"));
        assert_eq!(res.status, SignatureStatus::Error);
        assert_eq!(res.signer_label(), "unknown");
    }

    #[test]
    fn signer_label_formats_each_status_cleanly() {
        let verified = AuthenticodeInfo {
            target_path: r"C:\App\a.exe".to_string(),
            status: SignatureStatus::Verified,
            signer: Some("Microsoft Corporation".to_string()),
            issuer: None,
            is_catalog_signed: false,
            trust_error_code: None,
        };
        assert_eq!(verified.signer_label(), "Microsoft Corporation");

        let untrusted = AuthenticodeInfo {
            target_path: r"C:\App\b.exe".to_string(),
            status: SignatureStatus::SignedUntrusted,
            signer: Some("SelfSigned Dev".to_string()),
            issuer: None,
            is_catalog_signed: false,
            trust_error_code: Some(0x800B_0109),
        };
        assert_eq!(untrusted.signer_label(), "SelfSigned Dev (untrusted)");

        let unsigned = AuthenticodeInfo {
            target_path: r"C:\App\c.exe".to_string(),
            status: SignatureStatus::Unsigned,
            signer: None,
            issuer: None,
            is_catalog_signed: false,
            trust_error_code: None,
        };
        assert_eq!(unsigned.signer_label(), "unsigned");
    }
}
