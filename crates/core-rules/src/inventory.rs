use std::collections::HashSet;

use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::blacklist::is_exact_or_under;
use crate::env::normalize_display_path;

/// Windows registry hive source for an installed software Uninstall entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallSource {
    /// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` (64-bit view).
    Hklm64,
    /// `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall` (32-bit view).
    Hklm32,
    /// `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`.
    Hkcu,
    /// `HKEY_USERS\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`.
    HkuUser,
}

/// Source hive for an installed Appx / MSIX package entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppxSource {
    /// Current user's `AppModel\Repository\Packages`.
    UserRepository,
    /// Machine-wide `HKLM\...\AppxAllUserStore\Applications`.
    AllUserStore,
    /// Inbox OS `HKLM\...\AppxAllUserStore\InboxApplications`.
    InboxStore,
}

/// Single installed application record collected from Windows Uninstall registry hives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallEntry {
    pub registry_key: String,
    pub source: UninstallSource,
    pub display_name: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub display_icon: Option<String>,
    #[serde(default)]
    pub is_system_component: bool,
}

/// Single installed Appx / MSIX package record collected from Windows AppModel / Appx hives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppxPackageEntry {
    pub package_full_name: String,
    pub package_name: String,
    pub package_family_name: String,
    pub source: AppxSource,
    pub display_name: Option<String>,
    pub install_location: Option<String>,
}

/// Non-fatal diagnostics captured while collecting the local software inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryDiagnostics {
    pub hklm64_count: usize,
    pub hklm32_count: usize,
    pub user_uninstall_count: usize,
    pub appx_package_count: usize,
    pub warnings: Vec<String>,
}

/// Snapshot of installed Win32 desktop applications and Appx / MSIX packages on a machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSoftwareInventory {
    pub uninstall_entries: Vec<UninstallEntry>,
    pub appx_packages: Vec<AppxPackageEntry>,
    #[serde(default)]
    pub diagnostics: InventoryDiagnostics,
}

impl InstalledSoftwareInventory {
    /// Constructs an inventory from explicit entries (useful for deterministic unit tests and
    /// IPC-forwarded snapshots).
    pub fn from_entries(
        uninstall_entries: Vec<UninstallEntry>,
        appx_packages: Vec<AppxPackageEntry>,
    ) -> Self {
        let mut diagnostics = InventoryDiagnostics {
            appx_package_count: appx_packages.len(),
            ..InventoryDiagnostics::default()
        };
        for entry in &uninstall_entries {
            match entry.source {
                UninstallSource::Hklm64 => diagnostics.hklm64_count += 1,
                UninstallSource::Hklm32 => diagnostics.hklm32_count += 1,
                UninstallSource::Hkcu | UninstallSource::HkuUser => {
                    diagnostics.user_uninstall_count += 1;
                }
            }
        }
        Self {
            uninstall_entries,
            appx_packages,
            diagnostics,
        }
    }

    /// Collects installed Win32 Uninstall entries and Appx packages from the local Windows host
    /// using the current process user context (`HKLM` 64/32 + `HKCU`).
    pub fn collect_local() -> Self {
        Self::collect_for_user_sid(None)
    }

    /// Collects installed Win32 Uninstall entries and Appx packages from the local Windows host.
    ///
    /// When `user_sid` is `Some(sid)` (for example, passed from a normal-privilege UI into an
    /// elevated Helper to avoid `Administrator` hive mismatch), per-user hives are read from
    /// `HKEY_USERS\<sid>\...` instead of `HKCU`.
    pub fn collect_for_user_sid(user_sid: Option<&str>) -> Self {
        let env = crate::env::EnvContext::from_current_process();
        Self::collect_for_user_sid_with_env(user_sid, &env)
    }

    /// Collects installed Win32 Uninstall entries and Appx packages from the local Windows host,
    /// expanding `REG_EXPAND_SZ` values (`%LOCALAPPDATA%`, `%USERPROFILE%`, etc.) against an
    /// explicit [`crate::env::EnvContext`] rather than the elevated Helper's `Administrator` env.
    pub fn collect_for_user_sid_with_env(
        user_sid: Option<&str>,
        expand_env: &crate::env::EnvContext,
    ) -> Self {
        #[cfg(windows)]
        {
            win_registry::collect_inventory_windows(user_sid, expand_env)
        }
        #[cfg(not(windows))]
        {
            let _ = (user_sid, expand_env);
            Self::default()
        }
    }

    /// Returns `true` if the inventory contains zero uninstall entries and zero Appx packages.
    pub fn is_empty(&self) -> bool {
        self.uninstall_entries.is_empty() && self.appx_packages.is_empty()
    }
}

/// Pre-indexed view of [`InstalledSoftwareInventory`] optimized for O(1)/fast candidate checks.
#[derive(Debug, Clone, Default)]
pub struct InstalledSoftwareIndex {
    installed_dirs: Vec<String>,
    appx_families: HashSet<String>,
    appx_package_names: HashSet<String>,
    compact_names: HashSet<String>,
    significant_tokens: HashSet<String>,
    uninstall_count: usize,
    appx_count: usize,
}

impl InstalledSoftwareIndex {
    /// Builds a normalized lookup index from an [`InstalledSoftwareInventory`].
    pub fn build(inventory: &InstalledSoftwareInventory) -> Self {
        let mut installed_dirs_set: HashSet<String> = HashSet::new();
        let mut appx_families: HashSet<String> = HashSet::new();
        let mut appx_package_names: HashSet<String> = HashSet::new();
        let mut compact_names: HashSet<String> = HashSet::new();
        let mut significant_tokens: HashSet<String> = HashSet::new();

        for entry in &inventory.uninstall_entries {
            if !is_guid_like(&entry.registry_key) {
                index_name_signals(
                    &entry.registry_key,
                    &mut compact_names,
                    &mut significant_tokens,
                );
            }
            if let Some(name) = &entry.display_name {
                index_name_signals(name, &mut compact_names, &mut significant_tokens);
            }
            if let Some(publisher) = &entry.publisher {
                index_name_signals(publisher, &mut compact_names, &mut significant_tokens);
            }
            if let Some(loc) = &entry.install_location {
                if let Some(dir) = extract_dir_from_registry_value(loc, false) {
                    index_installed_dir(
                        &dir,
                        &mut installed_dirs_set,
                        &mut compact_names,
                        &mut significant_tokens,
                    );
                }
            }
            if let Some(uninst) = &entry.uninstall_string {
                if let Some(dir) = extract_dir_from_registry_value(uninst, true) {
                    index_installed_dir(
                        &dir,
                        &mut installed_dirs_set,
                        &mut compact_names,
                        &mut significant_tokens,
                    );
                }
            }
            if let Some(icon) = &entry.display_icon {
                if let Some(dir) = extract_dir_from_registry_value(icon, true) {
                    index_installed_dir(
                        &dir,
                        &mut installed_dirs_set,
                        &mut compact_names,
                        &mut significant_tokens,
                    );
                }
            }
        }

        for pkg in &inventory.appx_packages {
            let fam_lower = pkg.package_family_name.trim().to_ascii_lowercase();
            if !fam_lower.is_empty() {
                appx_families.insert(fam_lower);
            }
            let name_lower = pkg.package_name.trim().to_ascii_lowercase();
            if !name_lower.is_empty() {
                appx_package_names.insert(name_lower.clone());
                index_name_signals(
                    &pkg.package_name,
                    &mut compact_names,
                    &mut significant_tokens,
                );
                // Also index individual dotted components (e.g. `CanonicalGroupLimited.Ubuntu` -> `Ubuntu`).
                for part in pkg.package_name.split('.') {
                    if part.len() >= 3 {
                        index_name_signals(part, &mut compact_names, &mut significant_tokens);
                    }
                }
            }
            if let Some(display) = &pkg.display_name {
                if !is_indirect_resource_string(display) {
                    index_name_signals(display, &mut compact_names, &mut significant_tokens);
                }
            }
            if let Some(loc) = &pkg.install_location {
                if let Some(dir) = extract_dir_from_registry_value(loc, false) {
                    installed_dirs_set.insert(dir);
                }
            }
        }

        let mut installed_dirs: Vec<String> = installed_dirs_set.into_iter().collect();
        installed_dirs.sort();

        Self {
            installed_dirs,
            appx_families,
            appx_package_names,
            compact_names,
            significant_tokens,
            uninstall_count: inventory.uninstall_entries.len(),
            appx_count: inventory.appx_packages.len(),
        }
    }

    /// Number of Win32 Uninstall entries indexed.
    #[inline]
    pub const fn uninstall_count(&self) -> usize {
        self.uninstall_count
    }

    /// Number of Appx / MSIX packages indexed.
    #[inline]
    pub const fn appx_count(&self) -> usize {
        self.appx_count
    }

    /// Checks whether a normalized candidate path is directly covered by an installed directory
    /// (exact match, ancestor of an installed dir, or descendant of an installed dir).
    pub fn matches_installed_path(&self, normalized_path: &str) -> bool {
        if normalized_path.is_empty() {
            return false;
        }
        self.installed_dirs.iter().any(|inst| {
            is_exact_or_under(normalized_path, inst) || is_exact_or_under(inst, normalized_path)
        })
    }

    /// Checks whether an Appx `PackageFamilyName` (folder name under `%LOCALAPPDATA%\Packages`)
    /// is currently registered as installed.
    pub fn is_appx_family_installed(&self, family_or_dir_name: &str) -> bool {
        let lower = family_or_dir_name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        if self.appx_families.contains(&lower) || self.appx_package_names.contains(&lower) {
            return true;
        }
        if let Some((pkg_name, _pub_id)) = split_package_family_name(&lower) {
            if self.appx_package_names.contains(pkg_name) {
                return true;
            }
        }
        false
    }

    /// Checks whether an application folder name (e.g. `"Cursor"`, `"Slack"`, `"JetBrains"`)
    /// corresponds to any currently installed Win32 application or Appx package.
    pub fn matches_installed_name(&self, folder_name: &str) -> bool {
        let compact = compact_identifier(folder_name);
        if compact.is_empty() {
            return false;
        }

        // 1. Exact normalized compact name match (handles short names like `qq`, `uv`, `7zip` safely).
        if self.compact_names.contains(&compact) {
            return true;
        }

        // 2. Significant token match against installed names / publishers / install folder names.
        let tokens = extract_significant_tokens(folder_name);
        for tok in &tokens {
            if self.significant_tokens.contains(tok) || self.compact_names.contains(tok) {
                return true;
            }
        }

        // 3. Conservative substring match only for sufficiently distinctive compact names (>= 5 chars).
        let compact_chars = compact.chars().count();
        if compact_chars >= 5 {
            for installed in &self.compact_names {
                let installed_chars = installed.chars().count();
                if installed_chars >= 5
                    && (installed.starts_with(&compact)
                        || compact.starts_with(installed.as_str())
                        || (compact_chars >= 6 && installed.contains(&compact))
                        || (installed_chars >= 6 && compact.contains(installed.as_str())))
                {
                    return true;
                }
            }
        }

        false
    }
}

/// Parses a Windows Appx `PackageFullName` into `(package_name, package_family_name)`.
///
/// Format: `<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`
/// Example: `CanonicalGroupLimited.Ubuntu_2204.3.63.0_x64__79rhkp1fndgsc`
///   -> `("CanonicalGroupLimited.Ubuntu", "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc")`.
pub fn parse_appx_package_full_name(full_name: &str) -> Option<(String, String)> {
    let trimmed = full_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first_sep = trimmed.find('_')?;
    let last_sep = trimmed.rfind('_')?;
    if first_sep == 0 || last_sep <= first_sep || last_sep + 1 >= trimmed.len() {
        return None;
    }
    let pkg_name = &trimmed[..first_sep];
    let publisher_id = &trimmed[last_sep + 1..];
    if !is_valid_appx_publisher_id(publisher_id) {
        return None;
    }
    let family_name = format!("{pkg_name}_{publisher_id}");
    Some((pkg_name.to_string(), family_name))
}

/// Splits a `PackageFamilyName` (`<Name>_<13-char-publisher-id>`) if syntactically valid.
pub fn split_package_family_name(name: &str) -> Option<(&str, &str)> {
    let trimmed = name.trim();
    let sep = trimmed.rfind('_')?;
    if sep == 0 || sep + 1 >= trimmed.len() {
        return None;
    }
    let pkg_name = &trimmed[..sep];
    let publisher_id = &trimmed[sep + 1..];
    if !is_valid_appx_publisher_id(publisher_id) {
        return None;
    }
    Some((pkg_name, publisher_id))
}

/// Validates a 13-character Crockford-like Base32 Windows Appx PublisherId (e.g. `8wekyb3d8bbwe`).
pub fn is_valid_appx_publisher_id(s: &str) -> bool {
    s.len() == 13 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Returns `true` if `s` is a Windows indirect resource string like `@{Pkg?ms-resource://...}`.
pub(crate) fn is_indirect_resource_string(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("@{") || t.starts_with("ms-resource:")
}

/// Extracts a normalized lowercase directory path from an `InstallLocation`, `UninstallString`,
/// or `DisplayIcon` registry string, ignoring generic OS installer hosts like `msiexec.exe`.
pub(crate) fn extract_dir_from_registry_value(raw: &str, may_have_args: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        let end_quote = rest.find('"')?;
        &rest[..end_quote]
    } else if may_have_args {
        extract_unquoted_path_prefix(trimmed)
    } else {
        trimmed
    };

    // Strip trailing icon index suffix `,0` / `,-101` often found in DisplayIcon.
    let without_icon_idx = strip_icon_index_suffix(candidate.trim());
    let display = normalize_display_path(without_icon_idx);
    let norm = normalize_path_for_hash(&display);

    // Must look like an absolute drive path (`x:\...`).
    let bytes = norm.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }

    // If the extracted path points to an executable/script file, take its parent directory.
    let dir = if looks_like_executable_file(&norm) {
        let (parent, file) = norm.rsplit_once('\\')?;
        if is_generic_os_installer_binary(file) {
            return None;
        }
        parent.to_string()
    } else {
        norm
    };

    // Never index bare drive roots or top-level system container directories as an app install dir.
    if is_too_broad_install_dir(&dir) {
        return None;
    }

    Some(dir)
}

fn extract_unquoted_path_prefix(s: &str) -> &str {
    // Look for common executable extensions followed by whitespace or `,` (e.g. `C:\Program Files\Foo\uninst.exe /S`).
    let lower = s.to_ascii_lowercase();
    for ext in [".exe", ".msi", ".bat", ".cmd", ".ico", ".dll"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            if end == s.len()
                || s.as_bytes()[end].is_ascii_whitespace()
                || s.as_bytes()[end] == b','
            {
                return &s[..end];
            }
        }
    }
    // Otherwise trim any trailing CLI switch starting with ` /` or ` -`.
    if let Some(pos) = s.find(" /").or_else(|| s.find(" -")) {
        return s[..pos].trim();
    }
    s
}

fn strip_icon_index_suffix(s: &str) -> &str {
    if let Some((prefix, suffix)) = s.rsplit_once(',') {
        let suf = suffix.trim();
        let digits = suf.strip_prefix('-').unwrap_or(suf);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return prefix;
        }
    }
    s
}

fn looks_like_executable_file(norm_path: &str) -> bool {
    let Some((_, leaf)) = norm_path.rsplit_once('\\') else {
        return false;
    };
    let Some((_, ext)) = leaf.rsplit_once('.') else {
        return false;
    };
    matches!(ext, "exe" | "msi" | "bat" | "cmd" | "ico" | "dll" | "lnk")
}

fn is_generic_os_installer_binary(file_lower: &str) -> bool {
    matches!(
        file_lower,
        "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "regsvr32.exe"
            | "control.exe"
            | "explorer.exe"
    )
}

pub(crate) fn is_too_broad_install_dir(norm_dir: &str) -> bool {
    // Reject `c:`, `c:\windows`, `c:\windows\system32`, `c:\program files`, `c:\program files (x86)`,
    // `c:\programdata`, `c:\users`, `c:\users\<name>`, `c:\users\<name>\appdata\local`, etc.
    let segs: Vec<&str> = norm_dir.split('\\').collect();
    if segs.len() <= 2 {
        return true;
    }
    let after_drive = &norm_dir[3..];
    if after_drive == "windows\\system32"
        || after_drive == "windows\\syswow64"
        || after_drive == "program files\\common files"
        || after_drive == "program files (x86)\\common files"
    {
        return true;
    }
    if segs[1] == "users" && segs.len() <= 5 {
        // `c:\users\<user>`, `c:\users\<user>\appdata`, `c:\users\<user>\appdata\local`
        if segs.len() <= 3 {
            return true;
        }
        if segs[3] == "appdata"
            && (segs.len() == 4
                || (segs.len() == 5
                    && matches!(segs[4], "local" | "roaming" | "locallow" | "temp")))
        {
            return true;
        }
    }
    false
}

fn index_installed_dir(
    norm_dir: &str,
    installed_dirs: &mut HashSet<String>,
    compact_names: &mut HashSet<String>,
    significant_tokens: &mut HashSet<String>,
) {
    installed_dirs.insert(norm_dir.to_string());
    // Also index meaningful trailing folder segments (e.g. `...\Tencent\WeChat` -> `Tencent`, `WeChat`).
    let segs: Vec<&str> = norm_dir.split('\\').collect();
    for seg in segs.iter().rev().take(2) {
        if !is_generic_container_segment(seg) {
            index_name_signals(seg, compact_names, significant_tokens);
        }
    }
}

pub(crate) fn is_generic_container_segment(seg_lower: &str) -> bool {
    matches!(
        seg_lower,
        "program files"
            | "program files (x86)"
            | "programdata"
            | "users"
            | "appdata"
            | "local"
            | "roaming"
            | "locallow"
            | "programs"
            | "common files"
            | "bin"
            | "app"
            | "current"
            | "install"
            | "uninstall"
            | "windows"
            | "system32"
            | "syswow64"
            | "windowsapps"
    )
}

pub(crate) fn is_guid_like(s: &str) -> bool {
    let t = s.trim();
    t.starts_with('{') && t.ends_with('}') && t.len() >= 32
}

fn index_name_signals(
    raw: &str,
    compact_names: &mut HashSet<String>,
    significant_tokens: &mut HashSet<String>,
) {
    let compact = compact_identifier(raw);
    if compact.len() >= 2 && !is_stopword(&compact) {
        compact_names.insert(compact);
    }
    for tok in extract_significant_tokens(raw) {
        significant_tokens.insert(tok);
    }
}

/// Produces a lowercase alphanumeric compact identifier suitable for cross-matching folder names
/// and registry `DisplayName` / `Publisher` strings (preserving Unicode letters/digits for CJK).
pub(crate) fn compact_identifier(input: &str) -> String {
    let stripped = strip_parenthetical_and_version_noise(input);
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out
}

/// Splits an application or publisher name into normalized significant tokens (len >= 3, non-stopword).
pub(crate) fn extract_significant_tokens(input: &str) -> Vec<String> {
    let stripped = strip_parenthetical_and_version_noise(input);
    let mut raw_words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_is_lower_or_digit = false;

    for ch in stripped.chars() {
        if ch.is_alphanumeric() {
            // Split camelCase boundaries (`VisualStudio` -> `Visual`, `Studio`).
            if ch.is_uppercase() && prev_is_lower_or_digit && !cur.is_empty() {
                raw_words.push(std::mem::take(&mut cur));
            }
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
            prev_is_lower_or_digit = ch.is_lowercase() || ch.is_ascii_digit();
        } else {
            if !cur.is_empty() {
                raw_words.push(std::mem::take(&mut cur));
            }
            prev_is_lower_or_digit = false;
        }
    }
    if !cur.is_empty() {
        raw_words.push(cur);
    }

    let mut out = Vec::new();
    for word in raw_words {
        if is_version_or_arch_token(&word) || is_stopword(&word) {
            continue;
        }
        // Require >= 3 chars for ASCII tokens, >= 2 chars for CJK/non-ASCII tokens (e.g. `微信`, `钉钉`).
        let char_count = word.chars().count();
        let is_ascii = word.is_ascii();
        if ((is_ascii && char_count >= 3) || (!is_ascii && char_count >= 2)) && !out.contains(&word)
        {
            out.push(word);
        }
    }
    out
}

pub(crate) fn strip_parenthetical_and_version_noise(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut depth = 0usize;
    for ch in input.chars() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

pub(crate) fn is_version_or_arch_token(word: &str) -> bool {
    if matches!(
        word,
        "x64" | "x86" | "arm64" | "win64" | "win32" | "64bit" | "32bit"
    ) {
        return true;
    }
    if word.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(rest) = word.strip_prefix('v') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

pub(crate) fn is_stopword(word: &str) -> bool {
    matches!(
        word,
        "inc"
            | "llc"
            | "ltd"
            | "corp"
            | "corporation"
            | "co"
            | "company"
            | "gmbh"
            | "sro"
            | "software"
            | "technologies"
            | "technology"
            | "systems"
            | "group"
            | "labs"
            | "studio"
            | "studios"
            | "foundation"
            | "project"
            | "app"
            | "apps"
            | "application"
            | "client"
            | "desktop"
            | "server"
            | "service"
            | "runtime"
            | "sdk"
            | "tool"
            | "tools"
            | "helper"
            | "agent"
            | "update"
            | "updater"
            | "installer"
            | "setup"
            | "uninstall"
            | "uninstaller"
            | "windows"
            | "microsoft"
            | "for"
            | "the"
            | "and"
            | "with"
            | "data"
            | "local"
            | "roaming"
            | "cache"
            | "temp"
            | "tmp"
            | "log"
            | "logs"
            | "bin"
            | "lib"
            | "program"
            | "files"
            | "common"
            | "user"
            | "users"
            | "default"
            | "edition"
            | "community"
            | "professional"
            | "enterprise"
            | "free"
            | "pro"
            | "plus"
            | "beta"
            | "preview"
            | "nightly"
            | "canary"
            | "stable"
            | "machine"
            | "msi"
            | "exe"
    )
}

#[cfg(windows)]
mod win_registry {
    use std::collections::HashSet;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
        ERROR_SUCCESS,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD,
        REG_EXPAND_SZ, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{
        parse_appx_package_full_name, AppxPackageEntry, AppxSource, InstalledSoftwareInventory,
        InventoryDiagnostics, UninstallEntry, UninstallSource,
    };

    const UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const APPMODEL_USER_PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    const APPMODEL_CLASSES_HIVE_PACKAGES: &str =
        r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    const APPX_ALL_USER_APPS: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
    const APPX_INBOX_APPS: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\InboxApplications";

    struct OwnedHkey(HKEY);

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is closed exactly once on drop.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn collect_inventory_windows(
        user_sid: Option<&str>,
        expand_env: &crate::env::EnvContext,
    ) -> InstalledSoftwareInventory {
        let mut uninstall_entries = Vec::new();
        let mut appx_packages = Vec::new();
        let mut seen_appx_full: HashSet<String> = HashSet::new();
        let mut diagnostics = InventoryDiagnostics::default();

        // 1. HKLM 64-bit Uninstall view
        let before = uninstall_entries.len();
        read_uninstall_hive(
            HKEY_LOCAL_MACHINE,
            UNINSTALL_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
            UninstallSource::Hklm64,
            expand_env,
            &mut uninstall_entries,
            &mut diagnostics.warnings,
        );
        diagnostics.hklm64_count = uninstall_entries.len() - before;

        // 2. HKLM 32-bit (WOW6432Node) Uninstall view
        let before = uninstall_entries.len();
        read_uninstall_hive(
            HKEY_LOCAL_MACHINE,
            UNINSTALL_SUBKEY,
            KEY_READ | KEY_WOW64_32KEY,
            UninstallSource::Hklm32,
            expand_env,
            &mut uninstall_entries,
            &mut diagnostics.warnings,
        );
        diagnostics.hklm32_count = uninstall_entries.len() - before;

        // 3. Per-user Uninstall + Appx Repository (HKCU or HKEY_USERS\<sid> + <sid>_Classes)
        let before_user = uninstall_entries.len();
        let mut appx_acc = AppxCollectAcc {
            expand_env,
            seen_full: &mut seen_appx_full,
            out: &mut appx_packages,
            warnings: &mut diagnostics.warnings,
        };
        if let Some(sid) = user_sid.map(str::trim).filter(|s| !s.is_empty()) {
            let sid_uninstall = format!(r"{sid}\{UNINSTALL_SUBKEY}");
            let sid_uninstall_wow32 =
                format!(r"{sid}\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall");
            read_uninstall_hive(
                HKEY_USERS,
                &sid_uninstall,
                KEY_READ | KEY_WOW64_64KEY,
                UninstallSource::HkuUser,
                expand_env,
                &mut uninstall_entries,
                appx_acc.warnings,
            );
            read_uninstall_hive(
                HKEY_USERS,
                &sid_uninstall,
                KEY_READ | KEY_WOW64_32KEY,
                UninstallSource::HkuUser,
                expand_env,
                &mut uninstall_entries,
                appx_acc.warnings,
            );
            let mut optional_warnings = Vec::new();
            read_uninstall_hive(
                HKEY_USERS,
                &sid_uninstall_wow32,
                KEY_READ | KEY_WOW64_32KEY,
                UninstallSource::HkuUser,
                expand_env,
                &mut uninstall_entries,
                &mut optional_warnings,
            );

            // On Windows, per-user `HKCU\Software\Classes` is mounted under `HKEY_USERS\<SID>_Classes`
            // (UsrClass.dat), NOT redirected under `HKEY_USERS\<SID>\Software\Classes`.
            let sid_classes_appx = format!(r"{sid}_Classes\{APPMODEL_CLASSES_HIVE_PACKAGES}");
            let opened_classes = read_appx_hive(
                HKEY_USERS,
                &sid_classes_appx,
                KEY_READ,
                AppxSource::UserRepository,
                &mut appx_acc,
                false,
            );
            if !opened_classes {
                let sid_fallback_appx = format!(r"{sid}\{APPMODEL_USER_PACKAGES}");
                let opened_fallback = read_appx_hive(
                    HKEY_USERS,
                    &sid_fallback_appx,
                    KEY_READ,
                    AppxSource::UserRepository,
                    &mut appx_acc,
                    false,
                );
                if !opened_fallback {
                    appx_acc.warnings.push(format!(
                        "unable to open Appx hive '{sid_classes_appx}' or fallback '{sid_fallback_appx}' (UserRepository)"
                    ));
                }
            }
        } else {
            read_uninstall_hive(
                HKEY_CURRENT_USER,
                UNINSTALL_SUBKEY,
                KEY_READ | KEY_WOW64_64KEY,
                UninstallSource::Hkcu,
                expand_env,
                &mut uninstall_entries,
                appx_acc.warnings,
            );
            read_uninstall_hive(
                HKEY_CURRENT_USER,
                UNINSTALL_SUBKEY,
                KEY_READ | KEY_WOW64_32KEY,
                UninstallSource::Hkcu,
                expand_env,
                &mut uninstall_entries,
                appx_acc.warnings,
            );
            let mut optional_warnings = Vec::new();
            read_uninstall_hive(
                HKEY_CURRENT_USER,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_32KEY,
                UninstallSource::Hkcu,
                expand_env,
                &mut uninstall_entries,
                &mut optional_warnings,
            );

            let _ = read_appx_hive(
                HKEY_CURRENT_USER,
                APPMODEL_USER_PACKAGES,
                KEY_READ,
                AppxSource::UserRepository,
                &mut appx_acc,
                true,
            );
        }
        // Deduplicate per-user uninstall entries when 64-bit and 32-bit views map to the same key.
        let mut seen_user_keys: HashSet<String> = HashSet::new();
        let mut deduped_idx = before_user;
        for idx in before_user..uninstall_entries.len() {
            let key_lower = uninstall_entries[idx].registry_key.to_ascii_lowercase();
            if seen_user_keys.insert(key_lower) {
                if deduped_idx != idx {
                    uninstall_entries.swap(deduped_idx, idx);
                }
                deduped_idx += 1;
            }
        }
        uninstall_entries.truncate(deduped_idx);
        diagnostics.user_uninstall_count = uninstall_entries.len() - before_user;

        // 4. Machine-wide AppxAllUserStore (Applications + InboxApplications)
        let _ = read_appx_hive(
            HKEY_LOCAL_MACHINE,
            APPX_ALL_USER_APPS,
            KEY_READ | KEY_WOW64_64KEY,
            AppxSource::AllUserStore,
            &mut appx_acc,
            true,
        );
        let _ = read_appx_hive(
            HKEY_LOCAL_MACHINE,
            APPX_INBOX_APPS,
            KEY_READ | KEY_WOW64_64KEY,
            AppxSource::InboxStore,
            &mut appx_acc,
            true,
        );

        diagnostics.appx_package_count = appx_packages.len();

        InstalledSoftwareInventory {
            uninstall_entries,
            appx_packages,
            diagnostics,
        }
    }

    fn open_key(root: HKEY, subkey: &str, sam: REG_SAM_FLAGS) -> Result<OwnedHkey, u32> {
        let wide = to_wide_null(subkey);
        let mut handle = HKEY::default();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is valid output storage.
        let status =
            unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), sam, &mut handle) };
        if status == ERROR_SUCCESS {
            Ok(OwnedHkey(handle))
        } else {
            Err(status.0)
        }
    }

    fn enum_subkeys(parent: HKEY) -> Vec<String> {
        let mut names = Vec::new();
        let mut buf = vec![0u16; 512];
        let mut index = 0u32;
        let mut consecutive_errors = 0u32;

        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` is valid writable UTF-16 storage of length `len`.
            let status = unsafe {
                RegEnumKeyExW(
                    parent,
                    index,
                    Some(windows::core::PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status == ERROR_SUCCESS {
                let actual = (len as usize).min(buf.len());
                names.push(String::from_utf16_lossy(&buf[..actual]));
                index = index.saturating_add(1);
                consecutive_errors = 0;
            } else if status == ERROR_NO_MORE_ITEMS
                || status == ERROR_ACCESS_DENIED
                || status == ERROR_INVALID_HANDLE
            {
                break;
            } else if status == ERROR_MORE_DATA {
                if buf.len() >= 16_384 {
                    index = index.saturating_add(1);
                    consecutive_errors += 1;
                    if consecutive_errors >= 16 {
                        break;
                    }
                } else {
                    buf.resize(buf.len() * 2, 0);
                }
            } else {
                // Skip unreadable/corrupt subkey index safely, but stop promptly on persistent errors.
                index = index.saturating_add(1);
                consecutive_errors += 1;
                if consecutive_errors >= 16 || index > 100_000 {
                    break;
                }
            }
        }
        names
    }

    fn query_string_value(
        key: HKEY,
        value_name: &str,
        expand_env: Option<&crate::env::EnvContext>,
    ) -> Option<String> {
        let wide_name = to_wide_null(value_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut byte_len = 0u32;

        // First query required byte length.
        // SAFETY: Querying size with null data buffer is documented Win32 usage.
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
        if status != ERROR_SUCCESS || byte_len == 0 || byte_len > 65_536 {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }

        let mut bytes = vec![0u8; byte_len as usize];
        // SAFETY: `bytes` has capacity `byte_len`.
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
            if let Some(env) = expand_env {
                if let Ok(crate::env::PathExpansionOutcome::Expanded(exp)) =
                    env.expand_path_template(&text)
                {
                    if !exp.display.is_empty() {
                        return Some(exp.display);
                    }
                }
            }
        }
        Some(text)
    }

    fn query_dword_value(key: HKEY, value_name: &str) -> Option<u32> {
        let wide_name = to_wide_null(value_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut buf = [0u8; 4];
        let mut byte_len = 4u32;

        // SAFETY: 4-byte stack buffer matches `byte_len`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD && byte_len == 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn read_uninstall_hive(
        root: HKEY,
        subkey: &str,
        sam: REG_SAM_FLAGS,
        source: UninstallSource,
        expand_env: &crate::env::EnvContext,
        out: &mut Vec<UninstallEntry>,
        warnings: &mut Vec<String>,
    ) {
        let Ok(parent) = open_key(root, subkey, sam) else {
            warnings.push(format!(
                "unable to open uninstall hive '{subkey}' ({source:?})"
            ));
            return;
        };

        for child_name in enum_subkeys(parent.0) {
            let Ok(child) = open_key(parent.0, &child_name, sam) else {
                continue;
            };
            let display_name = query_string_value(child.0, "DisplayName", None);
            let publisher = query_string_value(child.0, "Publisher", None);
            let install_location = query_string_value(child.0, "InstallLocation", Some(expand_env));
            let uninstall_string = query_string_value(child.0, "UninstallString", Some(expand_env))
                .or_else(|| query_string_value(child.0, "QuietUninstallString", Some(expand_env)));
            let display_icon = query_string_value(child.0, "DisplayIcon", Some(expand_env));
            let is_system_component = query_dword_value(child.0, "SystemComponent") == Some(1);

            // Skip completely empty placeholder keys that carry no identifying metadata.
            if display_name.is_none()
                && publisher.is_none()
                && install_location.is_none()
                && uninstall_string.is_none()
                && display_icon.is_none()
            {
                continue;
            }

            out.push(UninstallEntry {
                registry_key: child_name,
                source,
                display_name,
                publisher,
                install_location,
                uninstall_string,
                display_icon,
                is_system_component,
            });
        }
    }

    struct AppxCollectAcc<'a> {
        expand_env: &'a crate::env::EnvContext,
        seen_full: &'a mut HashSet<String>,
        out: &'a mut Vec<AppxPackageEntry>,
        warnings: &'a mut Vec<String>,
    }

    fn read_appx_hive(
        root: HKEY,
        subkey: &str,
        sam: REG_SAM_FLAGS,
        source: AppxSource,
        acc: &mut AppxCollectAcc<'_>,
        warn_on_open_error: bool,
    ) -> bool {
        let Ok(parent) = open_key(root, subkey, sam) else {
            if warn_on_open_error {
                acc.warnings
                    .push(format!("unable to open Appx hive '{subkey}' ({source:?})"));
            }
            return false;
        };

        for child_name in enum_subkeys(parent.0) {
            let dedup_key = child_name.to_ascii_lowercase();
            if !acc.seen_full.insert(dedup_key) {
                continue;
            }
            let Some((package_name, package_family_name)) =
                parse_appx_package_full_name(&child_name)
            else {
                continue;
            };

            let (display_name, install_location) = match open_key(parent.0, &child_name, sam) {
                Ok(child) => (
                    query_string_value(child.0, "DisplayName", None),
                    query_string_value(child.0, "PackageRootFolder", Some(acc.expand_env))
                        .or_else(|| query_string_value(child.0, "Path", Some(acc.expand_env))),
                ),
                Err(_) => (None, None),
            };

            acc.out.push(AppxPackageEntry {
                package_full_name: child_name,
                package_name,
                package_family_name,
                source,
                display_name,
                install_location,
            });
        }
        true
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_appx_package_full_name_and_family_name() {
        let (name, family) = parse_appx_package_full_name(
            "CanonicalGroupLimited.Ubuntu_2204.3.63.0_x64__79rhkp1fndgsc",
        )
        .expect("valid PackageFullName");
        assert_eq!(name, "CanonicalGroupLimited.Ubuntu");
        assert_eq!(family, "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc");

        assert_eq!(
            split_package_family_name("Microsoft.WindowsTerminal_8wekyb3d8bbwe"),
            Some(("Microsoft.WindowsTerminal", "8wekyb3d8bbwe"))
        );
        assert_eq!(split_package_family_name("NotAnAppxFolder"), None);
    }

    #[test]
    fn extracts_install_dirs_from_quoted_uninstall_and_icon_strings() {
        assert_eq!(
            extract_dir_from_registry_value(
                r#""C:\Users\Alice\AppData\Local\Programs\Cursor\Uninstall Cursor.exe" /allusers"#,
                true
            ),
            Some(r"c:\users\alice\appdata\local\programs\cursor".to_string())
        );
        assert_eq!(
            extract_dir_from_registry_value(r"C:\Program Files\AcmeApp\acme.exe,0", true),
            Some(r"c:\program files\acmeapp".to_string())
        );
        // Generic OS installers in System32 must never pollute installed_dirs.
        assert_eq!(
            extract_dir_from_registry_value(
                r"MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}",
                true
            ),
            None
        );
        assert_eq!(
            extract_dir_from_registry_value(r"C:\Windows\System32\msiexec.exe /X{GUID}", true),
            None
        );
    }

    #[test]
    fn inventory_index_matches_installed_names_and_paths_without_false_positives() {
        let inv = InstalledSoftwareInventory::from_entries(
            vec![
                UninstallEntry {
                    registry_key: "{ABCD1234-1111-2222-3333-444455556666}".to_string(),
                    source: UninstallSource::Hklm64,
                    display_name: Some("Visual Studio Code (User)".to_string()),
                    publisher: Some("Microsoft Corporation".to_string()),
                    install_location: Some(r"C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code".to_string()),
                    uninstall_string: None,
                    display_icon: None,
                    is_system_component: false,
                },
                UninstallEntry {
                    registry_key: "WeChat".to_string(),
                    source: UninstallSource::Hklm32,
                    display_name: Some("微信".to_string()),
                    publisher: Some("Tencent Technology (Shenzhen) Company Limited".to_string()),
                    install_location: Some(r"C:\Program Files\Tencent\WeChat".to_string()),
                    uninstall_string: None,
                    display_icon: None,
                    is_system_component: false,
                },
            ],
            vec![AppxPackageEntry {
                package_full_name: "9426MICRO-STARINTERNATION.MSICenter_2.0.76.0_x64__kzh8wxbdkxb8p".to_string(),
                package_name: "9426MICRO-STARINTERNATION.MSICenter".to_string(),
                package_family_name: "9426MICRO-STARINTERNATION.MSICenter_kzh8wxbdkxb8p".to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("MSI Center".to_string()),
                install_location: Some(r"C:\Program Files\WindowsApps\9426MICRO-STARINTERNATION.MSICenter_2.0.76.0_x64__kzh8wxbdkxb8p".to_string()),
            }],
        );

        let idx = InstalledSoftwareIndex::build(&inv);
        assert!(idx.matches_installed_path(r"c:\program files\tencent\wechat"));
        assert!(idx.matches_installed_name("WeChat"));
        assert!(idx.matches_installed_name("Tencent"));
        assert!(idx.matches_installed_name("MSICenter"));
        assert!(idx.is_appx_family_installed("9426MICRO-STARINTERNATION.MSICenter_kzh8wxbdkxb8p"));
        assert!(!idx.matches_installed_name("LegacyRemovedTool"));
        assert!(!idx.is_appx_family_installed("OldVendor.DeletedApp_1234567890abc"));
    }
}
