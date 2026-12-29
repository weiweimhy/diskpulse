//! Privacy path redaction and forbidden shell-key constants shared across rule playbooks,
//! report exports, diagnostic summaries, and `diskpulse-cli --redact-paths`.
//!
//! Guarantees that personal Windows account names (including Unicode usernames, non-C profile
//! drives, space-containing account names, and UNC user paths) are replaced with `%USERPROFILE%`
//! while preserving non-personal system paths such as `C:\Users\Public` or `C:\ProgramData\...`.

use crate::env::{normalize_display_path, EnvContext};

/// Forbidden YAML/JSON keys that indicate an attempt to smuggle arbitrary shell/CLI execution
/// into declarative playbooks or external payloads.
pub const FORBIDDEN_SHELL_KEYS: &[&str] = &[
    "shell",
    "shell_command",
    "shell_cmd",
    "cmd",
    "command",
    "commands",
    "powershell",
    "pwsh",
    "script",
    "scripts",
    "exec",
    "execute",
    "bash",
    "run",
    "run_command",
    "cli",
    "args",
    "argv",
    "executable",
];

/// Well-known non-personal Windows user container names under `<Drive>:\Users\`.
const NON_PERSONAL_USER_DIRS: &[&str] = &["public", "default", "default user", "all users"];

/// Redacts a Windows path by replacing the active user's `%USERPROFILE%` prefix (as well as any
/// personal `<Drive>:\Users\<username>` or UNC `\\host\share\Users\<username>` prefix) with
/// `%USERPROFILE%`.
pub fn redact_user_path(raw_path: &str, env: &EnvContext) -> String {
    let normalized = normalize_display_path(raw_path);
    if normalized.is_empty() {
        return String::new();
    }

    if let Some(profile) = env.get("USERPROFILE") {
        let clean_profile = normalize_display_path(profile);
        if !clean_profile.is_empty() {
            if let Some(redacted) =
                replace_prefix_case_insensitive(&normalized, &clean_profile, "%USERPROFILE%")
            {
                return redacted;
            }
        }
    }

    if let Some(redacted) = redact_generic_users_prefix(&normalized) {
        return redacted;
    }
    if let Some(redacted) = redact_unc_users_prefix(&normalized) {
        return redacted;
    }

    normalized
}

/// Redacts any embedded user profile paths (`%USERPROFILE%` or `<Drive>:\Users\<name>` /
/// `\\host\share\Users\<name>`) inside free-form text (such as playbook descriptions, signer
/// summaries, or exported reports).
pub fn redact_embedded_paths_in_text(text: &str, env: &EnvContext) -> String {
    let mut out = text.to_string();

    if let Some(profile) = env
        .get("USERPROFILE")
        .map(|s| s.trim().trim_end_matches(['\\', '/']))
        .filter(|s| !s.is_empty())
    {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let Some((start, end)) = find_case_insensitive_path_span(&out, search_from, profile)
            else {
                break;
            };
            out.replace_range(start..end, "%USERPROFILE%");
            search_from = start + "%USERPROFILE%".len();
        }
    }

    let mut search_from = 0usize;
    while search_from < out.len() {
        let Some((start, end)) = find_embedded_users_path_span(&out, search_from) else {
            break;
        };
        out.replace_range(start..end, "%USERPROFILE%");
        search_from = start + "%USERPROFILE%".len();
    }

    out
}

fn replace_prefix_case_insensitive(path: &str, prefix: &str, replacement: &str) -> Option<String> {
    let path_chars: Vec<char> = path.chars().collect();
    let pref_chars: Vec<char> = prefix.chars().collect();
    if pref_chars.is_empty() || path_chars.len() < pref_chars.len() {
        return None;
    }

    let prefix_head: String = path_chars[..pref_chars.len()].iter().collect();
    if prefix_head.to_lowercase() != prefix.to_lowercase() {
        return None;
    }

    if path_chars.len() == pref_chars.len() {
        return Some(replacement.to_string());
    }
    if path_chars[pref_chars.len()] == '\\' {
        let rest: String = path_chars[pref_chars.len()..].iter().collect();
        return Some(format!("{replacement}{rest}"));
    }
    None
}

fn redact_generic_users_prefix(normalized: &str) -> Option<String> {
    let bytes = normalized.as_bytes();
    if bytes.len() < 9 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let after_drive = &normalized[3..];
    let mut parts = after_drive.split('\\');
    let first = parts.next()?;
    if !first.eq_ignore_ascii_case("users") {
        return None;
    }
    let username = parts.next()?;
    if username.is_empty()
        || NON_PERSONAL_USER_DIRS
            .iter()
            .any(|np| username.eq_ignore_ascii_case(np))
    {
        return None;
    }

    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        Some("%USERPROFILE%".to_string())
    } else {
        Some(format!(r"%USERPROFILE%\{}", rest.join(r"\")))
    }
}

fn redact_unc_users_prefix(path: &str) -> Option<String> {
    if !path.starts_with(r"\\") {
        return None;
    }
    let after_prefix = &path[2..];
    let mut parts = after_prefix.splitn(5, '\\');
    let host = parts.next()?;
    let share = parts.next()?;
    let users_seg = parts.next()?;
    let user_name = parts.next()?;
    if host.is_empty()
        || share.is_empty()
        || !users_seg.eq_ignore_ascii_case("users")
        || user_name.is_empty()
        || user_name.starts_with('%')
    {
        return None;
    }
    let user_lower = user_name.to_lowercase();
    if NON_PERSONAL_USER_DIRS.contains(&user_lower.as_str()) {
        return None;
    }
    match parts.next() {
        Some(rest) if !rest.is_empty() => Some(format!(r"%USERPROFILE%\{rest}")),
        _ => Some("%USERPROFILE%".to_string()),
    }
}

fn find_case_insensitive_path_span(
    haystack: &str,
    from: usize,
    needle: &str,
) -> Option<(usize, usize)> {
    let needle_folded: Vec<char> = needle
        .chars()
        .flat_map(|c| {
            let norm = if c == '/' { '\\' } else { c };
            norm.to_lowercase()
        })
        .collect();
    if needle_folded.is_empty() {
        return None;
    }

    let mut folded: Vec<(char, usize, usize)> = Vec::with_capacity(haystack.len() - from);
    for (rel_idx, ch) in haystack[from..].char_indices() {
        let abs_start = from + rel_idx;
        let abs_end = abs_start + ch.len_utf8();
        let norm = if ch == '/' { '\\' } else { ch };
        for lc in norm.to_lowercase() {
            folded.push((lc, abs_start, abs_end));
        }
    }

    if folded.len() < needle_folded.len() {
        return None;
    }
    let nlen = needle_folded.len();
    for i in 0..=folded.len() - nlen {
        let mut matched = true;
        for j in 0..nlen {
            if folded[i + j].0 != needle_folded[j] {
                matched = false;
                break;
            }
        }
        if matched {
            let start_byte = folded[i].1;
            let end_byte = folded[i + nlen - 1].2;
            let boundary_ok = match haystack[end_byte..].chars().next() {
                None => true,
                Some(next_ch) => matches!(
                    next_ch,
                    '\\' | '/'
                        | ' '
                        | '\t'
                        | '\r'
                        | '\n'
                        | '"'
                        | '\''
                        | ')'
                        | ']'
                        | '}'
                        | ','
                        | ';'
                        | ':'
                ),
            };
            if boundary_ok {
                return Some((start_byte, end_byte));
            }
        }
    }
    None
}

fn is_closing_single_quote_boundary(tail: &str, quote_idx: usize) -> bool {
    match tail[quote_idx + 1..].chars().next() {
        None => true,
        Some(next) => matches!(
            next,
            ' ' | '\t' | '\r' | '\n' | ',' | ';' | ')' | ']' | '}' | '"'
        ),
    }
}

fn extract_users_segment(tail: &str) -> (&str, usize) {
    // Pass 1: find the earliest boundary that CANNOT occur inside a Windows username segment
    // (NTFS-illegal chars `" : < > | ? *`, control whitespace, closing brackets/semicolon,
    // or a closing single quote followed by end/whitespace/punctuation — while preserving
    // mid-name apostrophes such as `O'Connor` and commas inside path-terminated segments
    // such as `Smith, John\Cache`).
    let mut strict_end = tail.len();
    for (idx, ch) in tail.char_indices() {
        let is_strict = matches!(
            ch,
            '"' | ':' | ')' | ']' | '}' | ';' | '\r' | '\n' | '\t' | '<' | '>' | '|' | '?' | '*'
        ) || (ch == '\'' && is_closing_single_quote_boundary(tail, idx));
        if is_strict {
            strict_end = idx;
            break;
        }
    }
    let strict_candidate = &tail[..strict_end];

    if let Some(sep_pos) = strict_candidate.find(['\\', '/']) {
        let seg = strict_candidate[..sep_pos].trim_end();
        return (seg, sep_pos);
    }

    // No path separator before the strict boundary (bare profile path in prose, e.g.
    // `C:\Users\Alice, C:\Users\Bob`): also terminate at `,` while keeping mid-name apostrophes
    // such as `C:\Users\O'Connor` (closing single quotes were already split in Pass 1).
    let fallback_end = strict_candidate.find(',').unwrap_or(strict_candidate.len());
    let candidate = &strict_candidate[..fallback_end];

    for &non_personal in NON_PERSONAL_USER_DIRS {
        if let Some(prefix) = candidate.get(..non_personal.len()) {
            if prefix.eq_ignore_ascii_case(non_personal) {
                let rest = &candidate[non_personal.len()..];
                if rest.is_empty()
                    || rest.starts_with([' ', '\t', '\\', '/', ')', ']', '}', '"', '\'', ',', ';'])
                {
                    return (prefix, non_personal.len());
                }
            }
        }
    }

    let trimmed = candidate.trim_end();
    (trimmed, trimmed.len())
}

fn find_unc_prefix_start(text: &str, search_from: usize, users_sep_idx: usize) -> Option<usize> {
    if users_sep_idx <= search_from {
        return None;
    }
    let prefix = &text[search_from..users_sep_idx];
    let rel_unc = prefix.rfind(r"\\").or_else(|| prefix.rfind("//"))?;
    let abs_start = search_from + rel_unc;
    let host_and_share = &text[abs_start + 2..users_sep_idx];
    if host_and_share.is_empty()
        || host_and_share.contains(['"', '\'', ')', ']', '}', ',', ';', '\r', '\n', '\t'])
    {
        return None;
    }
    let normalized = host_and_share.replace('/', "\\");
    let parts: Vec<&str> = normalized.split('\\').collect();
    if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        Some(abs_start)
    } else {
        None
    }
}

fn find_embedded_users_path_span(text: &str, search_from: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = search_from;
    while i < bytes.len() {
        let is_drive_users = i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && (bytes[i + 8] == b'\\' || bytes[i + 8] == b'/');

        let is_sep_users = i + 7 <= bytes.len()
            && (bytes[i] == b'\\' || bytes[i] == b'/')
            && bytes[i + 1..i + 6].eq_ignore_ascii_case(b"users")
            && (bytes[i + 6] == b'\\' || bytes[i + 6] == b'/');

        let match_info = if is_drive_users {
            Some((i, i + 9))
        } else if is_sep_users {
            if let Some(unc_start) = find_unc_prefix_start(text, search_from, i) {
                Some((unc_start, i + 7))
            } else if i > search_from && bytes[i - 1] == b'$' {
                Some((i - 1, i + 7))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((abs_start, seg_start)) = match_info {
            let tail = &text[seg_start..];
            let (seg, seg_len) = extract_users_segment(tail);
            let seg_lower = seg.to_lowercase();
            if !seg.is_empty()
                && !seg.starts_with('%')
                && !NON_PERSONAL_USER_DIRS.contains(&seg_lower.as_str())
            {
                return Some((abs_start, seg_start + seg_len));
            }
        }

        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_custom_profile_generic_users_and_unc_paths() {
        let mut env = EnvContext::new();
        env.set("USERPROFILE", r"D:\Profiles\John Doe");

        assert_eq!(
            redact_user_path(r"D:\Profiles\John Doe\AppData\Local\Temp", &env),
            r"%USERPROFILE%\AppData\Local\Temp"
        );
        assert_eq!(
            redact_user_path(r"C:\Users\Alice\Downloads\big.iso", &env),
            r"%USERPROFILE%\Downloads\big.iso"
        );
        assert_eq!(
            redact_user_path(r"\\filesrv\share\Users\Bob\Cache", &env),
            r"%USERPROFILE%\Cache"
        );
        assert_eq!(
            redact_user_path(r"C:\Users\Public\Documents", &env),
            r"C:\Users\Public\Documents"
        );
        assert_eq!(
            redact_embedded_paths_in_text(
                r"Signed by Acme (D:\Profiles\John Doe\tool.exe) and C:\Users\Alice\a.txt",
                &env
            ),
            r"Signed by Acme (%USERPROFILE%\tool.exe) and %USERPROFILE%\a.txt"
        );

        let mut short_env = EnvContext::new();
        short_env.set("USERPROFILE", r"D:\Profiles\Al");
        assert_eq!(
            redact_embedded_paths_in_text(
                r"Keep D:\Profiles\Alice\a.txt intact, redact D:\Profiles\Al\b.txt",
                &short_env
            ),
            r"Keep D:\Profiles\Alice\a.txt intact, redact %USERPROFILE%\b.txt"
        );

        // Special valid Windows usernames containing apostrophes (`O'Connor`) or commas
        // (`Smith, John`) must be redacted completely without leaking trailing fragments,
        // while still respecting closing quotes and comma-separated prose paths.
        assert_eq!(
            redact_embedded_paths_in_text(r"Cache for C:\Users\O'Connor\Cache", &env),
            r"Cache for %USERPROFILE%\Cache"
        );
        assert_eq!(
            redact_embedded_paths_in_text(r"Rule 'C:\Users\O'Connor\Cache' matched", &env),
            r"Rule '%USERPROFILE%\Cache' matched"
        );
        assert_eq!(
            redact_embedded_paths_in_text(r"Home is 'C:\Users\O'Connor'", &env),
            r"Home is '%USERPROFILE%'"
        );
        assert_eq!(
            redact_embedded_paths_in_text(r"Cache for C:\Users\Smith, John\Cache", &env),
            r"Cache for %USERPROFILE%\Cache"
        );
        assert_eq!(
            redact_embedded_paths_in_text(r"'C:\Users\Alice', 'C:\Users\Bob'", &env),
            r"'%USERPROFILE%', '%USERPROFILE%'"
        );
        assert_eq!(
            redact_embedded_paths_in_text(r"C:\Users\Alice, C:\Users\Bob", &env),
            r"%USERPROFILE%, %USERPROFILE%"
        );
    }
}
