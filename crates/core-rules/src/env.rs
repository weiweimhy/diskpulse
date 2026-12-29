use std::collections::BTreeMap;

use core_protocol::normalize_path_for_hash;

use crate::error::RuleError;

/// Maximum recursive expansion passes for chained `%VAR%` definitions.
const MAX_EXPANSION_DEPTH: usize = 8;

/// System-wide Windows environment variables safe to inherit into an isolated per-user context
/// (e.g. inside an elevated Helper executing on behalf of a standard user).
const SYSTEM_ENV_WHITELIST: &[&str] = &[
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "WINDIR",
    "PROGRAMDATA",
    "ALLUSERSPROFILE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PUBLIC",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMSPEC",
];

/// Per-user environment variables that must be cleared when switching user profiles on a
/// process-inherited context to prevent leaking elevated `Administrator` paths.
const USER_SCOPED_STRIP_VARS: &[&str] = &["ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL"];

/// Injectable, case-insensitive Windows environment variable context for rule path expansion.
///
/// Crucially supports explicit `user_profile` injection so a privileged Helper never accidentally
/// resolves `%USERPROFILE%` / `%LOCALAPPDATA%` against the elevated `Administrator` account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvContext {
    vars: BTreeMap<String, String>,
}

/// Normalized result of expanding a rule path template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedPath {
    /// Original expanded path preserving display casing (separators normalized to `\`).
    pub display: String,
    /// Canonical lowercase path matching `core_protocol::normalize_path_for_hash` conventions.
    pub normalized: String,
    /// `true` if the expanded path contains glob wildcard characters (`*` or `?`).
    pub has_wildcard: bool,
}

/// Outcome of expanding a single path template against an [`EnvContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathExpansionOutcome {
    /// All `%VAR%` references resolved cleanly.
    Expanded(ExpandedPath),
    /// One or more `%VAR%` references were absent from the environment context (e.g. optional
    /// overrides like `%HF_HOME%` or `%OLLAMA_MODELS%` not set on this machine).
    Unresolved {
        template: String,
        missing_vars: Vec<String>,
    },
}

impl EnvContext {
    /// Creates an empty environment context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds an [`EnvContext`] anchored to an explicit Windows user profile directory
    /// (e.g. `C:\Users\Alice`), deriving standard per-user and system variables deterministically.
    pub fn from_user_profile(user_profile: impl AsRef<str>) -> Self {
        let profile = trim_trailing_seps(user_profile.as_ref().trim());
        let drive = extract_drive_prefix(&profile).unwrap_or_else(|| "C:".to_string());
        let mut ctx = Self::new();
        ctx.insert_system_defaults(&drive);
        ctx.apply_user_profile(&profile);
        ctx
    }

    /// Captures variables from the current process environment (normalizing keys to uppercase ASCII)
    /// and fills in standard derived variables if absent.
    pub fn from_current_process() -> Self {
        let mut ctx = Self::new();
        for (k, v) in std::env::vars() {
            if !k.is_empty() && !v.is_empty() {
                ctx.set(k, v);
            }
        }
        ctx.fill_derived_defaults();
        ctx
    }

    /// Builds an isolated [`EnvContext`] from explicit user-supplied context (suitable for an
    /// elevated Helper serving a standard user): inherits **only** machine-wide system variables
    /// from the current process, applies `user_profile` / optional `local_app_data`, and layers
    /// caller-supplied `user_overrides` (never leaking elevated account variables such as
    /// `ONEDRIVECONSUMER`, `CARGO_HOME`, or `HF_HOME`).
    pub fn from_user_context(
        user_profile: impl AsRef<str>,
        local_app_data: Option<&str>,
        user_overrides: &BTreeMap<String, String>,
    ) -> Self {
        let mut ctx = Self::new();
        for (k, v) in std::env::vars() {
            let upper = k.trim().to_ascii_uppercase();
            if !v.is_empty() && SYSTEM_ENV_WHITELIST.contains(&upper.as_str()) {
                ctx.set(upper, v);
            }
        }

        let profile = trim_trailing_seps(user_profile.as_ref().trim());
        let drive = ctx
            .get("SYSTEMDRIVE")
            .and_then(extract_drive_prefix)
            .or_else(|| extract_drive_prefix(&profile))
            .unwrap_or_else(|| "C:".to_string());
        ctx.insert_system_defaults(&drive);

        if !profile.is_empty() {
            ctx.apply_user_profile(&profile);
        }

        if let Some(local) = local_app_data
            .map(|s| trim_trailing_seps(s.trim()))
            .filter(|s| !s.is_empty())
        {
            let clean_local = normalize_display_path(&local);
            ctx.set("LOCALAPPDATA", &clean_local);
            ctx.set("TEMP", format!(r"{clean_local}\Temp"));
            ctx.set("TMP", format!(r"{clean_local}\Temp"));
        }

        for (k, v) in user_overrides {
            let trimmed_v = v.trim();
            if !k.trim().is_empty() && !trimmed_v.is_empty() {
                ctx.set(k, trimmed_v);
            }
        }

        ctx.fill_derived_defaults();
        ctx
    }

    /// Captures system-level variables from the current process while overriding all per-user
    /// profile variables (`USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `TEMP`, `TMP`, `ONEDRIVE`,
    /// `HOMEDRIVE`, `HOMEPATH`) from an explicitly supplied `user_profile`, and stripping
    /// process-inherited OneDrive consumer/commercial variables to prevent cross-account bleed.
    ///
    /// Note: For cross-account UAC Helpers, prefer [`Self::from_user_context`] so no elevated
    /// user-scoped overrides (such as `CARGO_HOME` or `HF_HOME`) can leak from the Helper token.
    pub fn from_process_with_profile(user_profile: impl AsRef<str>) -> Self {
        let mut ctx = Self::from_current_process();
        for var in USER_SCOPED_STRIP_VARS {
            ctx.remove(var);
        }
        let profile = trim_trailing_seps(user_profile.as_ref().trim());
        if !profile.is_empty() {
            ctx.apply_user_profile(&profile);
        }
        ctx
    }

    /// Sets or overrides a variable (case-insensitive key).
    pub fn set(&mut self, key: impl AsRef<str>, value: impl Into<String>) {
        let k = key.as_ref().trim().to_ascii_uppercase();
        if !k.is_empty() {
            self.vars.insert(k, value.into());
        }
    }

    /// Builder-style variant of [`Self::set`].
    pub fn with_var(mut self, key: impl AsRef<str>, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    /// Removes a variable (case-insensitive key).
    pub fn remove(&mut self, key: impl AsRef<str>) -> Option<String> {
        let k = key.as_ref().trim().to_ascii_uppercase();
        self.vars.remove(&k)
    }

    /// Looks up a variable value by case-insensitive name.
    pub fn get(&self, key: &str) -> Option<&str> {
        let k = key.trim().to_ascii_uppercase();
        self.vars.get(&k).map(String::as_str)
    }

    /// Read-only view of all uppercase-keyed variables.
    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }

    /// Expands Windows `%VAR%` references in `template` (supports chained/nested variables with
    /// cycle detection) and normalizes the resulting path.
    pub fn expand_path_template(&self, template: &str) -> Result<PathExpansionOutcome, RuleError> {
        let mut current = template.trim().to_string();
        let mut missing_vars: Vec<String> = Vec::new();

        for depth in 0..=MAX_EXPANSION_DEPTH {
            let (next, changed, pass_missing, first_var) = self.expand_single_pass(&current);
            for var in pass_missing {
                if !missing_vars.iter().any(|v| v == &var) {
                    missing_vars.push(var);
                }
            }
            if !changed {
                current = next;
                break;
            }
            if depth == MAX_EXPANSION_DEPTH {
                return Err(RuleError::EnvExpansionCycle {
                    template: template.to_string(),
                    var_name: first_var.unwrap_or_else(|| "UNKNOWN".to_string()),
                });
            }
            current = next;
        }

        if !missing_vars.is_empty() {
            return Ok(PathExpansionOutcome::Unresolved {
                template: template.to_string(),
                missing_vars,
            });
        }

        let unquoted = strip_matching_outer_quotes(current.trim());
        let display = normalize_display_path(unquoted);
        let normalized = normalize_path_for_hash(&display);
        let has_wildcard = normalized.contains('*') || normalized.contains('?');

        Ok(PathExpansionOutcome::Expanded(ExpandedPath {
            display,
            normalized,
            has_wildcard,
        }))
    }

    fn expand_single_pass(&self, input: &str) -> (String, bool, Vec<String>, Option<String>) {
        let chars: Vec<char> = input.chars().collect();
        let mut out = String::with_capacity(input.len());
        let mut changed = false;
        let mut missing = Vec::new();
        let mut first_expanded_var: Option<String> = None;

        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                    let end = i + 1 + rel_end;
                    let var_name: String = chars[i + 1..end].iter().collect();
                    if is_env_placeholder_name(&var_name) {
                        let upper = var_name.to_ascii_uppercase();
                        if let Some(val) = self.vars.get(&upper) {
                            if first_expanded_var.is_none() {
                                first_expanded_var = Some(upper);
                            }
                            out.push_str(strip_matching_outer_quotes(val.trim()));
                            changed = true;
                        } else {
                            missing.push(upper);
                            out.push('%');
                            out.push_str(&var_name);
                            out.push('%');
                        }
                        i = end + 1;
                        continue;
                    }
                }
            }
            out.push(chars[i]);
            i += 1;
        }

        (out, changed, missing, first_expanded_var)
    }

    fn insert_system_defaults(&mut self, drive: &str) {
        self.vars
            .entry("SYSTEMDRIVE".to_string())
            .or_insert_with(|| drive.to_string());
        self.vars
            .entry("SYSTEMROOT".to_string())
            .or_insert_with(|| format!(r"{drive}\Windows"));
        self.vars
            .entry("WINDIR".to_string())
            .or_insert_with(|| format!(r"{drive}\Windows"));
        self.vars
            .entry("PROGRAMDATA".to_string())
            .or_insert_with(|| format!(r"{drive}\ProgramData"));
        self.vars
            .entry("ALLUSERSPROFILE".to_string())
            .or_insert_with(|| format!(r"{drive}\ProgramData"));
        self.vars
            .entry("PROGRAMFILES".to_string())
            .or_insert_with(|| format!(r"{drive}\Program Files"));
        self.vars
            .entry("PROGRAMFILES(X86)".to_string())
            .or_insert_with(|| format!(r"{drive}\Program Files (x86)"));
        self.vars
            .entry("PUBLIC".to_string())
            .or_insert_with(|| format!(r"{drive}\Users\Public"));
    }

    fn apply_user_profile(&mut self, profile: &str) {
        if profile.is_empty() {
            return;
        }
        let clean = normalize_display_path(profile);
        if let Some(drive) = extract_drive_prefix(&clean) {
            self.set("HOMEDRIVE", &drive);
            if let Some(rest) = clean.strip_prefix(&drive) {
                self.set("HOMEPATH", rest);
            }
        }
        self.set("USERPROFILE", &clean);
        self.set("LOCALAPPDATA", format!(r"{clean}\AppData\Local"));
        self.set("APPDATA", format!(r"{clean}\AppData\Roaming"));
        self.set("TEMP", format!(r"{clean}\AppData\Local\Temp"));
        self.set("TMP", format!(r"{clean}\AppData\Local\Temp"));
        self.set("ONEDRIVE", format!(r"{clean}\OneDrive"));
    }

    fn fill_derived_defaults(&mut self) {
        let drive = self
            .get("SYSTEMDRIVE")
            .and_then(extract_drive_prefix)
            .or_else(|| self.get("USERPROFILE").and_then(extract_drive_prefix))
            .unwrap_or_else(|| "C:".to_string());
        self.insert_system_defaults(&drive);

        if let Some(profile) = self.get("USERPROFILE").map(str::to_string) {
            let clean = normalize_display_path(&profile);
            self.vars
                .entry("LOCALAPPDATA".to_string())
                .or_insert_with(|| format!(r"{clean}\AppData\Local"));
            self.vars
                .entry("APPDATA".to_string())
                .or_insert_with(|| format!(r"{clean}\AppData\Roaming"));
            self.vars
                .entry("TEMP".to_string())
                .or_insert_with(|| format!(r"{clean}\AppData\Local\Temp"));
            self.vars
                .entry("TMP".to_string())
                .or_insert_with(|| format!(r"{clean}\AppData\Local\Temp"));
        }
    }
}

fn strip_matching_outer_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_env_placeholder_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | '-' | '.'))
}

fn trim_trailing_seps(input: &str) -> String {
    input.replace('/', "\\").trim_end_matches('\\').to_string()
}

fn extract_drive_prefix(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Normalizes separators (`/` -> `\`), collapses redundant internal backslashes (preserving UNC),
/// and trims trailing backslashes while preserving original casing for display.
pub(crate) fn normalize_display_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let replaced = trimmed.replace('/', "\\");
    let stripped = if let Some(rest) = replaced.strip_prefix(r"\\?\") {
        if let Some(unc_rest) = rest
            .strip_prefix("UNC\\")
            .or_else(|| rest.strip_prefix("unc\\"))
        {
            format!(r"\\{unc_rest}")
        } else {
            rest.to_string()
        }
    } else {
        replaced
    };

    let is_unc = stripped.starts_with(r"\\");
    let mut collapsed = String::with_capacity(stripped.len());
    let mut prev_sep = false;

    for (idx, ch) in stripped.chars().enumerate() {
        if ch == '\\' {
            if (is_unc && idx < 2) || !prev_sep {
                collapsed.push('\\');
                prev_sep = true;
            }
        } else {
            collapsed.push(ch);
            prev_sep = false;
        }
    }

    if is_unc && collapsed == r"\\" {
        collapsed
    } else {
        collapsed.trim_end_matches('\\').to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_user_profile_expands_standard_and_case_insensitive_vars() {
        let ctx = EnvContext::from_user_profile(r"C:\Users\Alice\");

        let uv = ctx
            .expand_path_template(r"%LocalAppData%\uv\cache")
            .unwrap();
        assert_eq!(
            uv,
            PathExpansionOutcome::Expanded(ExpandedPath {
                display: r"C:\Users\Alice\AppData\Local\uv\cache".to_string(),
                normalized: r"c:\users\alice\appdata\local\uv\cache".to_string(),
                has_wildcard: false,
            })
        );

        let prog86 = ctx
            .expand_path_template(r"%ProgramFiles(x86)%/Tencent/QQ/")
            .unwrap();
        assert_eq!(
            prog86,
            PathExpansionOutcome::Expanded(ExpandedPath {
                display: r"C:\Program Files (x86)\Tencent\QQ".to_string(),
                normalized: r"c:\program files (x86)\tencent\qq".to_string(),
                has_wildcard: false,
            })
        );
    }

    #[test]
    fn unresolved_optional_env_vars_are_reported_not_faked() {
        let ctx = EnvContext::from_user_profile(r"C:\Users\Alice");
        let outcome = ctx.expand_path_template(r"%OLLAMA_MODELS%\blobs").unwrap();
        assert_eq!(
            outcome,
            PathExpansionOutcome::Unresolved {
                template: r"%OLLAMA_MODELS%\blobs".to_string(),
                missing_vars: vec!["OLLAMA_MODELS".to_string()],
            }
        );
    }

    #[test]
    fn nested_env_vars_expand_and_cycles_fail_safely() {
        let ctx = EnvContext::from_user_profile(r"C:\Users\张三")
            .with_var("CARGO_HOME", r"%USERPROFILE%\.cargo");
        let expanded = ctx
            .expand_path_template(r"%CARGO_HOME%\registry\cache")
            .unwrap();
        assert_eq!(
            expanded,
            PathExpansionOutcome::Expanded(ExpandedPath {
                display: r"C:\Users\张三\.cargo\registry\cache".to_string(),
                normalized: r"c:\users\张三\.cargo\registry\cache".to_string(),
                has_wildcard: false,
            })
        );

        let cyclic = EnvContext::new().with_var("A", "%B%").with_var("B", "%A%");
        let err = cyclic.expand_path_template(r"%A%\sub").unwrap_err();
        assert!(matches!(err, RuleError::EnvExpansionCycle { .. }));
    }

    #[test]
    fn explicit_profile_overrides_process_user_profile() {
        let ctx = EnvContext::from_process_with_profile(r"D:\Users\StandardUser");
        assert_eq!(ctx.get("USERPROFILE"), Some(r"D:\Users\StandardUser"));
        assert_eq!(
            ctx.get("LOCALAPPDATA"),
            Some(r"D:\Users\StandardUser\AppData\Local")
        );
        assert_eq!(
            ctx.get("APPDATA"),
            Some(r"D:\Users\StandardUser\AppData\Roaming")
        );
    }

    #[test]
    fn from_user_context_isolates_user_overrides_and_honors_explicit_local_appdata() {
        let mut overrides = BTreeMap::new();
        overrides.insert("HF_HOME".to_string(), r"E:\AI\HuggingFace".to_string());
        overrides.insert(
            "ONEDRIVECOMMERCIAL".to_string(),
            r"D:\Users\StandardUser\OneDrive - Acme".to_string(),
        );

        let ctx = EnvContext::from_user_context(
            r"D:\Users\StandardUser",
            Some(r"E:\CustomLocalAppData"),
            &overrides,
        );

        assert_eq!(ctx.get("USERPROFILE"), Some(r"D:\Users\StandardUser"));
        assert_eq!(ctx.get("LOCALAPPDATA"), Some(r"E:\CustomLocalAppData"));
        assert_eq!(ctx.get("TEMP"), Some(r"E:\CustomLocalAppData\Temp"));
        assert_eq!(ctx.get("HF_HOME"), Some(r"E:\AI\HuggingFace"));
        assert_eq!(
            ctx.get("ONEDRIVECOMMERCIAL"),
            Some(r"D:\Users\StandardUser\OneDrive - Acme")
        );
        // Must still contain system-wide defaults even when isolated.
        assert!(ctx.get("SYSTEMROOT").is_some());
        assert!(ctx.get("PROGRAMFILES").is_some());
    }
}
