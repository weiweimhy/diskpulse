//! Read-only, zero-recursion, size-bounded (`<= 1 MiB`) lightweight configuration probes for
//! discovering user-customized non-default application data paths (V1.2 Spec 04 §4.3).
//!
//! Supported probes:
//! - **Steam**: `<steam_install_dir>\steamapps\libraryfolders.vdf` -> `ent-steam-library`
//! - **WeChat 3.x / 4.0**: `%APPDATA%\Tencent\WeChat\All Users\config\3ebffe94.ini` and
//!   `HKCU\Software\Tencent\{WeChat,Weixin}` `FileSavePath` -> `im-wechat-files` + `im-wechat-cache`
//! - **QQ / NTQQ**: `%PUBLIC%\Documents\Tencent\QQ\UserDataInfo.ini` -> `im-qq-data` + `im-qq-cache`
//!
//! Safety invariants:
//! - Strictly read-only; never modifies any YAML or application config file on disk.
//! - Zero directory recursion and strict `MAX_PROBE_FILE_BYTES` (1 MiB) cap per config file.
//! - Never reads user documents, chat databases, or credentials.
//! - Every discovered path is validated as a local absolute drive path and screened against
//!   [`ProtectedBlacklist`] + structural container roots before binding to a rule.
//! - Missing or malformed config files produce non-fatal warnings and never block startup or scan.

use std::collections::HashSet;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::blacklist::ProtectedBlacklist;
use crate::env::{normalize_display_path, EnvContext, PathExpansionOutcome};
use crate::inventory::InstalledSoftwareInventory;

/// Maximum configuration file size read by any lightweight path probe (1 MiB).
pub const MAX_PROBE_FILE_BYTES: u64 = 1024 * 1024;

/// A single dynamically probed non-default path template bound to an existing built-in rule ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicPathBinding {
    pub rule_id: String,
    pub path_template: String,
    pub probe_source: String,
}

/// Dynamically discovered non-default application paths and non-fatal probe warnings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicPathHints {
    pub bindings: Vec<DynamicPathBinding>,
    pub warnings: Vec<String>,
}

impl DynamicPathHints {
    /// Creates an empty [`DynamicPathHints`] collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when no dynamic bindings were discovered.
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Appends a dynamic binding while deduplicating `(rule_id, normalized_path_template)`.
    pub fn add_binding(
        &mut self,
        rule_id: impl Into<String>,
        path_template: impl Into<String>,
        probe_source: impl Into<String>,
    ) {
        let rule_id = rule_id.into();
        let path_template = path_template.into();
        let probe_source = probe_source.into();
        let norm_new = normalize_path_for_hash(&path_template);
        if rule_id.is_empty() || norm_new.is_empty() {
            return;
        }
        let already_exists = self
            .bindings
            .iter()
            .any(|b| b.rule_id == rule_id && normalize_path_for_hash(&b.path_template) == norm_new);
        if !already_exists {
            self.bindings.push(DynamicPathBinding {
                rule_id,
                path_template,
                probe_source,
            });
        }
    }

    /// Binds a validated Steam `steamapps` library path to `ent-steam-library`.
    pub fn add_steam_library(
        &mut self,
        steamapps_path: impl Into<String>,
        probe_source: impl Into<String>,
    ) {
        self.add_binding("ent-steam-library", steamapps_path, probe_source);
    }

    /// Binds a validated WeChat 3.x or 4.0 data root to `im-wechat-files` and its known safe
    /// cache subdirectories to `im-wechat-cache`.
    pub fn add_wechat_root(
        &mut self,
        root_path: impl Into<String>,
        is_v4: bool,
        probe_source: impl Into<String>,
    ) {
        let root = normalize_display_path(&root_path.into());
        let source = probe_source.into();
        if root.is_empty() {
            return;
        }
        self.add_binding("im-wechat-files", root.clone(), source.clone());
        if is_v4 || root.to_ascii_lowercase().ends_with(r"\xwechat_files") {
            self.add_binding("im-wechat-cache", format!(r"{root}\*\cache"), source);
        } else {
            self.add_binding(
                "im-wechat-cache",
                format!(r"{root}\*\FileStorage\Cache"),
                source.clone(),
            );
            self.add_binding(
                "im-wechat-cache",
                format!(r"{root}\*\FileStorage\Sns\Cache"),
                source.clone(),
            );
            self.add_binding(
                "im-wechat-cache",
                format!(r"{root}\*\FileStorage\Temp"),
                source,
            );
        }
    }

    /// Binds a validated QQ / NTQQ personal data root to `im-qq-data` and its thumbnail cache
    /// pattern to `im-qq-cache`.
    pub fn add_qq_root(&mut self, root_path: impl Into<String>, probe_source: impl Into<String>) {
        let root = normalize_display_path(&root_path.into());
        let source = probe_source.into();
        if root.is_empty() {
            return;
        }
        self.add_binding("im-qq-data", root.clone(), source.clone());
        self.add_binding(
            "im-qq-cache",
            format!(r"{root}\*\nt_qq\nt_data\Pic\*\Thumb"),
            source,
        );
    }
}

/// Injectable local configuration sources for deterministic testing and offline fixture runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeSources {
    pub steam_vdf_paths: Vec<PathBuf>,
    pub wechat_ini_path: Option<PathBuf>,
    pub wechat_v3_registry_path: Option<String>,
    pub wechat_v4_registry_path: Option<String>,
    pub qq_ini_path: Option<PathBuf>,
}

/// Probes local Windows configuration files and per-user registry values (read-only, bounded
/// `<= 1 MiB`) to discover non-default Steam, WeChat 3.x/4.0, and QQ/NTQQ data directories.
pub fn probe_local_dynamic_paths(
    env: &EnvContext,
    inventory: Option<&InstalledSoftwareInventory>,
    user_sid: Option<&str>,
) -> DynamicPathHints {
    let steam_vdf_paths = collect_steam_vdf_candidates(env, inventory);
    let wechat_ini_path = env
        .get("APPDATA")
        .filter(|s| !s.trim().is_empty())
        .map(|appdata| {
            PathBuf::from(normalize_display_path(appdata))
                .join("Tencent")
                .join("WeChat")
                .join("All Users")
                .join("config")
                .join("3ebffe94.ini")
        });
    let qq_ini_path = env
        .get("PUBLIC")
        .filter(|s| !s.trim().is_empty())
        .map(|public| {
            PathBuf::from(normalize_display_path(public))
                .join("Documents")
                .join("Tencent")
                .join("QQ")
                .join("UserDataInfo.ini")
        });

    #[cfg(windows)]
    let (wechat_v3_registry_path, wechat_v4_registry_path) = (
        win_reg::read_user_string_value(user_sid, r"Software\Tencent\WeChat", "FileSavePath", env),
        win_reg::read_user_string_value(user_sid, r"Software\Tencent\Weixin", "FileSavePath", env),
    );
    #[cfg(not(windows))]
    let (wechat_v3_registry_path, wechat_v4_registry_path) = {
        let _ = user_sid;
        (None, None)
    };

    let sources = ProbeSources {
        steam_vdf_paths,
        wechat_ini_path,
        wechat_v3_registry_path,
        wechat_v4_registry_path,
        qq_ini_path,
    };

    probe_dynamic_paths_with_sources(env, &sources)
}

/// Runs the lightweight config probes against explicitly supplied file paths and registry strings,
/// enforcing the `<= 1 MiB` read bound, local absolute path validation, and [`ProtectedBlacklist`]
/// + structural container root screening.
pub fn probe_dynamic_paths_with_sources(
    env: &EnvContext,
    sources: &ProbeSources,
) -> DynamicPathHints {
    let blacklist = ProtectedBlacklist::from_env(env);
    let mut hints = DynamicPathHints::new();

    // 1. Steam `libraryfolders.vdf`
    let mut seen_vdf_paths: HashSet<String> = HashSet::new();
    for vdf_path in &sources.steam_vdf_paths {
        let norm_file = normalize_path_for_hash(&vdf_path.to_string_lossy());
        if norm_file.is_empty() || !seen_vdf_paths.insert(norm_file) {
            continue;
        }
        match read_bounded_text_file(vdf_path) {
            Ok(Some(content)) => {
                let source_label = format!("steam_vdf:{}", vdf_path.display());
                for steamapps in parse_steam_library_vdf(&content) {
                    if let Err(reason) = validate_probed_root_safety(&steamapps, &blacklist) {
                        hints.warnings.push(format!(
                            "ignored unsafe Steam library path '{steamapps}' from '{}': {reason}",
                            vdf_path.display()
                        ));
                        continue;
                    }
                    hints.add_steam_library(steamapps, source_label.clone());
                }
            }
            Ok(None) => {}
            Err(warn) => hints.warnings.push(format!(
                "steam libraryfolders.vdf probe skipped '{}': {warn}",
                vdf_path.display()
            )),
        }
    }

    // 2. WeChat 3.x `3ebffe94.ini`
    if let Some(ini_path) = &sources.wechat_ini_path {
        match read_bounded_text_file(ini_path) {
            Ok(Some(content)) => {
                if let Some(root) = parse_wechat_save_path(&content, env) {
                    let is_v4 = root.to_ascii_lowercase().ends_with(r"\xwechat_files");
                    match validate_probed_root_safety(&root, &blacklist) {
                        Ok(()) => hints.add_wechat_root(
                            root,
                            is_v4,
                            format!("wechat_ini:{}", ini_path.display()),
                        ),
                        Err(reason) => hints.warnings.push(format!(
                            "ignored unsafe WeChat path '{root}' from '{}': {reason}",
                            ini_path.display()
                        )),
                    }
                }
            }
            Ok(None) => {}
            Err(warn) => hints.warnings.push(format!(
                "wechat config probe skipped '{}': {warn}",
                ini_path.display()
            )),
        }
    }

    // 3. WeChat 3.x registry `HKCU\Software\Tencent\WeChat\FileSavePath`
    if let Some(raw) = &sources.wechat_v3_registry_path {
        if let Some(root) = parse_wechat_save_path(raw, env) {
            let is_v4 = root.to_ascii_lowercase().ends_with(r"\xwechat_files");
            match validate_probed_root_safety(&root, &blacklist) {
                Ok(()) => hints.add_wechat_root(
                    root,
                    is_v4,
                    r"registry:HKCU\Software\Tencent\WeChat\FileSavePath",
                ),
                Err(reason) => hints.warnings.push(format!(
                    "ignored unsafe WeChat registry FileSavePath '{root}': {reason}"
                )),
            }
        }
    }

    // 4. WeChat 4.0 registry `HKCU\Software\Tencent\Weixin\FileSavePath`
    if let Some(raw) = &sources.wechat_v4_registry_path {
        if let Some(root) = parse_weixin4_save_path(raw, env) {
            let is_v4 = !root.to_ascii_lowercase().ends_with(r"\wechat files");
            match validate_probed_root_safety(&root, &blacklist) {
                Ok(()) => hints.add_wechat_root(
                    root,
                    is_v4,
                    r"registry:HKCU\Software\Tencent\Weixin\FileSavePath",
                ),
                Err(reason) => hints.warnings.push(format!(
                    "ignored unsafe Weixin 4.0 registry FileSavePath '{root}': {reason}"
                )),
            }
        }
    }

    // 5. QQ / NTQQ `%PUBLIC%\Documents\Tencent\QQ\UserDataInfo.ini`
    if let Some(qq_ini) = &sources.qq_ini_path {
        match read_bounded_text_file(qq_ini) {
            Ok(Some(content)) => {
                if let Some(root) = parse_qq_user_data_info(&content) {
                    match validate_probed_root_safety(&root, &blacklist) {
                        Ok(()) => hints.add_qq_root(root, format!("qq_ini:{}", qq_ini.display())),
                        Err(reason) => hints.warnings.push(format!(
                            "ignored unsafe QQ path '{root}' from '{}': {reason}",
                            qq_ini.display()
                        )),
                    }
                }
            }
            Ok(None) => {}
            Err(warn) => hints.warnings.push(format!(
                "qq UserDataInfo.ini probe skipped '{}': {warn}",
                qq_ini.display()
            )),
        }
    }

    hints
}

/// Parses Steam's `libraryfolders.vdf` (both modern block format with `"path"` keys and legacy
/// flat numeric `"1" "D:\\SteamLibrary"` format), unescaping `\\` -> `\` and returning normalized
/// `<library_root>\steamapps` paths.
///
/// Only valid local absolute Windows drive paths without `..` traversal or wildcards are returned.
pub fn parse_steam_library_vdf(content: &str) -> Vec<String> {
    let tokens = tokenize_vdf(content);
    let mut raw_paths: Vec<String> = Vec::new();
    let mut idx = 0usize;
    let mut depth = 0usize;
    let mut in_libraryfolders = false;
    let mut libraryfolders_depth = 0usize;
    let mut pending_key: Option<String> = None;

    while idx < tokens.len() {
        match &tokens[idx] {
            VdfToken::LBrace => {
                if depth == 0
                    && pending_key
                        .as_deref()
                        .is_some_and(|k| k.eq_ignore_ascii_case("libraryfolders"))
                {
                    in_libraryfolders = true;
                    libraryfolders_depth = 1;
                }
                depth += 1;
                pending_key = None;
            }
            VdfToken::RBrace => {
                if depth > 0 {
                    depth -= 1;
                    if in_libraryfolders && depth < libraryfolders_depth {
                        in_libraryfolders = false;
                    }
                }
                pending_key = None;
            }
            VdfToken::Str(val) => {
                if let Some(key) = pending_key.take() {
                    if in_libraryfolders {
                        if depth == libraryfolders_depth + 1 && key.eq_ignore_ascii_case("path") {
                            raw_paths.push(val.clone());
                        } else if depth == libraryfolders_depth
                            && !key.is_empty()
                            && key.bytes().all(|b| b.is_ascii_digit())
                        {
                            // Legacy flat VDF format: `"1" "D:\\SteamLibrary"`
                            raw_paths.push(val.clone());
                        }
                    }
                } else {
                    // Check if next token is `{` (this string names a block) or another string
                    // (this string is a key in a key-value pair).
                    pending_key = Some(val.clone());
                }
            }
        }
        idx += 1;
    }

    let mut result: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in raw_paths {
        let Some(clean) = sanitize_local_drive_path(&raw, true) else {
            continue;
        };
        let steamapps = if clean.to_ascii_lowercase().ends_with(r"\steamapps") {
            clean
        } else {
            format!(r"{clean}\steamapps")
        };
        let norm = normalize_path_for_hash(&steamapps);
        if seen.insert(norm) {
            result.push(steamapps);
        }
    }
    result
}

/// Parses WeChat 3.x (and explicit `xwechat_files`) custom save path strings from
/// `3ebffe94.ini` or `HKCU\Software\Tencent\WeChat\FileSavePath`.
///
/// - `MyDocument:` expands to `<USERPROFILE>\Documents\WeChat Files`.
/// - An absolute base directory (e.g. `D:\IMData`) resolves to `D:\IMData\WeChat Files` unless it
///   already ends with `\WeChat Files` or `\xwechat_files`.
/// - Returns `None` on empty, relative, UNC, wildcard, or `..`-traversal values.
pub fn parse_wechat_save_path(raw: &str, env: &EnvContext) -> Option<String> {
    parse_wechat_save_path_inner(raw, env, "WeChat Files")
}

/// Parses WeChat 4.0 (`Weixin`) custom save path strings from
/// `HKCU\Software\Tencent\Weixin\FileSavePath`.
///
/// - `MyDocument:` expands to `<USERPROFILE>\Documents\xwechat_files`.
/// - An absolute base directory (e.g. `D:\IMData`) resolves to `D:\IMData\xwechat_files` unless it
///   already ends with `\xwechat_files` or `\WeChat Files`.
pub fn parse_weixin4_save_path(raw: &str, env: &EnvContext) -> Option<String> {
    parse_wechat_save_path_inner(raw, env, "xwechat_files")
}

fn parse_wechat_save_path_inner(
    raw: &str,
    env: &EnvContext,
    default_folder_name: &str,
) -> Option<String> {
    let cleaned = extract_first_meaningful_line(raw)?;

    if cleaned
        .trim_end_matches(['\\', '/'])
        .eq_ignore_ascii_case("mydocument:")
    {
        let profile = env.get("USERPROFILE")?;
        let base = sanitize_local_drive_path(profile, false)?;
        return Some(format!(r"{base}\Documents\{default_folder_name}"));
    }

    let expanded = if cleaned.contains('%') {
        match env.expand_path_template(&cleaned) {
            Ok(PathExpansionOutcome::Expanded(exp)) => exp.display,
            _ => return None,
        }
    } else {
        cleaned
    };

    let base = sanitize_local_drive_path(&expanded, true)?;
    let lower = base.to_ascii_lowercase();
    if lower.ends_with(r"\wechat files") || lower.ends_with(r"\xwechat_files") {
        return Some(base);
    }
    Some(format!(r"{base}\{default_folder_name}"))
}

/// Parses QQ / NTQQ `%PUBLIC%\Documents\Tencent\QQ\UserDataInfo.ini` and returns the custom
/// non-default `UserDataSavePath` when configured (`UserDataSavePathType=2` or custom path).
///
/// - Returns `None` when `UserDataSavePathType=1` (standard My Documents, already covered by
///   static built-in rules) or when `UserDataSavePath` is missing/invalid/volume-root.
pub fn parse_qq_user_data_info(content: &str) -> Option<String> {
    let text = content.trim_start_matches('\u{FEFF}');
    let mut current_section: Option<String> = None;
    let mut save_path_type: Option<String> = None;
    let mut save_path: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            current_section = Some(line[1..line.len() - 1].trim().to_ascii_lowercase());
            continue;
        }
        // Only read keys at top-level or inside `[UserDataSet]`.
        if let Some(sec) = &current_section {
            if sec != "userdataset" {
                continue;
            }
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            continue;
        };
        let key = key_raw.trim();
        let val = strip_matching_quotes(val_raw.trim().trim_matches('\0'));
        if key.eq_ignore_ascii_case("UserDataSavePathType") {
            save_path_type = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("UserDataSavePath") {
            save_path = Some(val.to_string());
        }
    }

    // Type 1 = default My Documents (`%USERPROFILE%\Documents\Tencent Files`).
    if save_path_type.as_deref().map(str::trim) == Some("1") {
        return None;
    }

    let raw_path = save_path?;
    sanitize_local_drive_path(&raw_path, false)
}

/// Validates that a probed root path is safe to bind to a rule (not a protected OS/cloud/WSL path
/// and not a top-level structural container root such as `C:\Users`, `%USERPROFILE%`, `Documents`,
/// `Program Files`, or `ProgramData`).
pub(crate) fn validate_probed_root_safety(
    path: &str,
    blacklist: &ProtectedBlacklist,
) -> Result<(), String> {
    if path.contains('*') || path.contains('?') {
        return Err("probed root path must not contain wildcard characters".to_string());
    }
    if blacklist.classify_structural_container(path).is_some() {
        return Err("path targets a structural container root".to_string());
    }
    if let Some(kind) = blacklist.check_delete_forbidden(path) {
        return Err(format!("path hits delete blacklist ({kind:?})"));
    }
    if let Some(kind) = blacklist.check_junction_forbidden(path) {
        return Err(format!("path hits junction blacklist ({kind:?})"));
    }
    Ok(())
}

fn collect_steam_vdf_candidates(
    env: &EnvContext,
    inventory: Option<&InstalledSoftwareInventory>,
) -> Vec<PathBuf> {
    let mut dirs: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Some(inv) = inventory {
        for entry in &inv.uninstall_entries {
            let is_steam = entry.registry_key.eq_ignore_ascii_case("steam")
                || entry
                    .display_name
                    .as_deref()
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case("steam"));
            if !is_steam {
                continue;
            }
            if let Some(loc) = &entry.install_location {
                if let Some(clean) = sanitize_local_drive_path(loc, false) {
                    let norm = normalize_path_for_hash(&clean);
                    if seen.insert(norm) {
                        dirs.push(clean);
                    }
                }
            }
        }
    }

    for var in ["PROGRAMFILES(X86)", "PROGRAMFILES"] {
        if let Some(pf) = env.get(var) {
            if let Some(clean_pf) = sanitize_local_drive_path(pf, false) {
                let candidate = format!(r"{clean_pf}\Steam");
                let norm = normalize_path_for_hash(&candidate);
                if seen.insert(norm) {
                    dirs.push(candidate);
                }
            }
        }
    }

    dirs.into_iter()
        .map(|d| {
            PathBuf::from(d)
                .join("steamapps")
                .join("libraryfolders.vdf")
        })
        .collect()
}

fn read_bounded_text_file(path: &Path) -> Result<Option<String>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("open failed: {e}")),
    };

    if let Ok(meta) = file.metadata() {
        if !meta.is_file() {
            return Err("target is not a regular file".to_string());
        }
        if meta.len() > MAX_PROBE_FILE_BYTES {
            return Err(format!(
                "file size {} bytes exceeds probe limit ({MAX_PROBE_FILE_BYTES} bytes)",
                meta.len()
            ));
        }
    }

    let mut bytes = Vec::new();
    file.take(MAX_PROBE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read failed: {e}"))?;

    if bytes.len() as u64 > MAX_PROBE_FILE_BYTES {
        return Err(format!(
            "file exceeded probe limit ({MAX_PROBE_FILE_BYTES} bytes) during read"
        ));
    }

    Ok(Some(decode_config_bytes(&bytes)))
}

fn decode_config_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    let slice = if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        &bytes[3..]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn extract_first_meaningful_line(raw: &str) -> Option<String> {
    let text = raw.trim_start_matches('\u{FEFF}');
    for line in text.lines() {
        let cleaned =
            strip_matching_quotes(line.trim_matches(|c: char| c.is_whitespace() || c == '\0'))
                .trim();
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    None
}

fn strip_matching_quotes(s: &str) -> &str {
    let b = s.as_bytes();
    if b.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Validates and normalizes a local Windows drive path (`X:\...`, or `X:` when `allow_bare_drive`
/// is `true` because the caller will immediately append a concrete subdirectory such as
/// `\steamapps` or `\WeChat Files`). Rejects UNC paths, relative paths, control chars, wildcards,
/// alternate-data-stream colons, and `.` / `..` traversal segments.
fn sanitize_local_drive_path(raw: &str, allow_bare_drive: bool) -> Option<String> {
    let trimmed =
        strip_matching_quotes(raw.trim_matches(|c: char| c.is_whitespace() || c == '\0')).trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c == '\0' || (c as u32) < 0x20)
        || trimmed.contains('*')
        || trimmed.contains('?')
    {
        return None;
    }
    let display = normalize_display_path(trimmed);
    let bytes = display.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if bytes.len() == 2 {
        return if allow_bare_drive {
            Some(display)
        } else {
            None
        };
    }
    if bytes[2] != b'\\' {
        return None;
    }
    let tail = &display[3..];
    if tail.is_empty() || tail.contains(':') {
        return None;
    }
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        if seg
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return None;
        }
    }
    Some(display)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VdfToken {
    LBrace,
    RBrace,
    Str(String),
}

fn tokenize_vdf(content: &str) -> Vec<VdfToken> {
    let text = content.trim_start_matches('\u{FEFF}');
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() || ch == '\0' {
            i += 1;
            continue;
        }
        // Skip `//` line comments outside quoted strings.
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '{' {
            tokens.push(VdfToken::LBrace);
            i += 1;
            continue;
        }
        if ch == '}' {
            tokens.push(VdfToken::RBrace);
            i += 1;
            continue;
        }
        if ch == '"' {
            i += 1;
            let mut buf = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    match chars[i + 1] {
                        '\\' => {
                            buf.push('\\');
                            i += 2;
                        }
                        '"' => {
                            buf.push('"');
                            i += 2;
                        }
                        't' => {
                            buf.push('\t');
                            i += 2;
                        }
                        'n' => {
                            buf.push('\n');
                            i += 2;
                        }
                        other => {
                            // Preserve unescaped single-backslash Windows paths cleanly.
                            buf.push('\\');
                            buf.push(other);
                            i += 2;
                        }
                    }
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            tokens.push(VdfToken::Str(buf));
            continue;
        }

        // Unquoted token fallback (rare in hand-edited VDF files).
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && !matches!(chars[i], '{' | '}' | '"') {
            i += 1;
        }
        let s: String = chars[start..i].iter().collect();
        if !s.is_empty() {
            tokens.push(VdfToken::Str(s));
        }
    }

    tokens
}

#[cfg(windows)]
mod win_reg {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_USERS,
        KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SAM_FLAGS, REG_SZ,
        REG_VALUE_TYPE,
    };

    use crate::env::{EnvContext, PathExpansionOutcome};

    struct OwnedHkey(HKEY);
    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was returned by `RegOpenKeyExW` and is owned exclusively here.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    pub(super) fn read_user_string_value(
        user_sid: Option<&str>,
        subkey: &str,
        value_name: &str,
        env: &EnvContext,
    ) -> Option<String> {
        let (root, full_subkey) = match user_sid.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sid) => (HKEY_USERS, format!(r"{sid}\{subkey}")),
            None => (HKEY_CURRENT_USER, subkey.to_string()),
        };

        for sam in [KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY] {
            if let Some(key) = open_key(root, &full_subkey, sam) {
                if let Some(val) = query_string(key.0, value_name, env) {
                    return Some(val);
                }
            }
        }
        None
    }

    fn open_key(root: HKEY, subkey: &str, sam: REG_SAM_FLAGS) -> Option<OwnedHkey> {
        let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut handle = HKEY::default();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is valid output storage.
        let status =
            unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), sam, &mut handle) };
        if status == ERROR_SUCCESS {
            Some(OwnedHkey(handle))
        } else {
            None
        }
    }

    fn query_string(key: HKEY, value_name: &str, env: &EnvContext) -> Option<String> {
        let wide_name: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut byte_len = 0u32;

        // SAFETY: Querying byte length with null data buffer is standard Win32 usage.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                None,
                Some(&mut byte_len),
            )
        };
        if status != ERROR_SUCCESS || byte_len == 0 || byte_len > 32_768 {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }

        let mut bytes = vec![0u8; byte_len as usize];
        // SAFETY: `bytes` has length `byte_len`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(bytes.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
            return None;
        }
        let used = (byte_len as usize).min(bytes.len());
        let u16s: Vec<u16> = bytes[..used]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        let trimmed_len = u16s
            .iter()
            .rposition(|&c| c != 0)
            .map(|i| i + 1)
            .unwrap_or(0);
        let text = String::from_utf16_lossy(&u16s[..trimmed_len])
            .trim()
            .to_string();
        if text.is_empty() {
            return None;
        }
        if reg_type == REG_EXPAND_SZ {
            if let Ok(PathExpansionOutcome::Expanded(exp)) = env.expand_path_template(&text) {
                if !exp.display.is_empty() {
                    return Some(exp.display);
                }
            }
        }
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_steam_vdf_handles_modern_legacy_comments_unicode_and_dedup() {
        let modern_vdf = "\u{FEFF}// Steam library folders\n\
\"libraryfolders\"\n\
{\n\
\t\"0\"\n\
\t{\n\
\t\t\"path\"\t\t\"C:\\\\Program Files (x86)\\\\Steam\"\n\
\t\t\"apps\"\n\
\t\t{\n\
\t\t\t\"path\"\t\t\"Z:\\\\ShouldBeIgnoredInsideApps\"\n\
\t\t\t\"730\"\t\t\"35000000000\"\n\
\t\t}\n\
\t}\n\
\t\"1\"\n\
\t{\n\
\t\t\"path\"\t\t\"D:\\\\SteamLibrary\"\n\
\t}\n\
\t\"2\"\n\
\t{\n\
\t\t\"path\"\t\t\"E:\\\\游戏库\\\\Steam\\\\steamapps\"\n\
\t}\n\
\t\"3\"\n\
\t{\n\
\t\t\"path\"\t\t\"d:/steamlibrary/\"\n\
\t}\n\
\t\"4\"\n\
\t{\n\
\t\t\"path\"\t\t\"\\\\\\\\evil\\\\share\\\\steam\"\n\
\t}\n\
\t\"5\"\n\
\t{\n\
\t\t\"path\"\t\t\"D:\\\\Steam\\\\..\\\\Windows\"\n\
\t}\n\
}\n";

        let parsed = parse_steam_library_vdf(modern_vdf);
        assert_eq!(
            parsed,
            vec![
                r"C:\Program Files (x86)\Steam\steamapps".to_string(),
                r"D:\SteamLibrary\steamapps".to_string(),
                r"E:\游戏库\Steam\steamapps".to_string(),
            ]
        );

        let legacy_vdf = r#"
"LibraryFolders"
{
    "TimeNextStatsReport" "1600000000"
    "1" "F:\\OldSteamLib"
}
"#;
        assert_eq!(
            parse_steam_library_vdf(legacy_vdf),
            vec![r"F:\OldSteamLib\steamapps".to_string()]
        );
    }

    #[test]
    fn parse_wechat_and_weixin4_save_paths_cover_mydocument_custom_and_invalid() {
        let env = EnvContext::from_user_profile(r"C:\Users\张三");

        assert_eq!(
            parse_wechat_save_path("MyDocument:\0\r\n", &env),
            Some(r"C:\Users\张三\Documents\WeChat Files".to_string())
        );
        assert_eq!(
            parse_wechat_save_path(r"D:\IMData\", &env),
            Some(r"D:\IMData\WeChat Files".to_string())
        );
        assert_eq!(
            parse_wechat_save_path(r"D:\IMData\WeChat Files", &env),
            Some(r"D:\IMData\WeChat Files".to_string())
        );
        assert_eq!(
            parse_wechat_save_path(r"E:\WeChat4\xwechat_files", &env),
            Some(r"E:\WeChat4\xwechat_files".to_string())
        );
        assert_eq!(
            parse_weixin4_save_path("MyDocument:", &env),
            Some(r"C:\Users\张三\Documents\xwechat_files".to_string())
        );
        assert_eq!(
            parse_weixin4_save_path(r"D:\IMData", &env),
            Some(r"D:\IMData\xwechat_files".to_string())
        );

        // Invalid / UNC / traversal inputs must return None.
        assert_eq!(parse_wechat_save_path("", &env), None);
        assert_eq!(parse_wechat_save_path(r"\\server\share\WeChat", &env), None);
        assert_eq!(parse_wechat_save_path(r"D:\IM\..\Windows", &env), None);
        assert_eq!(parse_wechat_save_path(r"relative\path", &env), None);
    }

    #[test]
    fn parse_qq_user_data_info_handles_default_type1_custom_type2_and_bad_paths() {
        let type1 = "\u{FEFF}[UserDataSet]\r\nUserDataSavePathType=1\r\nUserDataSavePath=C:\\Users\\Alice\\Documents\\Tencent Files\r\n";
        assert_eq!(parse_qq_user_data_info(type1), None);

        let type2 = "; QQ config\r\n[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=D:\\IM\\Tencent Files\\\r\n";
        assert_eq!(
            parse_qq_user_data_info(type2),
            Some(r"D:\IM\Tencent Files".to_string())
        );

        let bare_drive = "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=D:\\\r\n";
        assert_eq!(parse_qq_user_data_info(bare_drive), None);

        let unc = "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=\\\\nas\\qq\r\n";
        assert_eq!(parse_qq_user_data_info(unc), None);
    }
}
