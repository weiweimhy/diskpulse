use xxhash_rust::xxh3::xxh3_64;

use crate::error::ProtocolError;

/// Sentinel `parent_hash` value reserved for a volume root node (e.g. `C:`).
pub const ROOT_PARENT_HASH: u64 = 0;

/// Replacement hash value used if `xxh3_64` ever evaluates to `0`, preserving `0`
/// strictly as the root parent sentinel.
pub const ZERO_HASH_FALLBACK: u64 = 1;

/// Normalizes a Windows single-volume identifier to canonical uppercase `<DRIVE>:` form (e.g. `C:`).
///
/// Accepts forms such as `"c"`, `"C:"`, `"c:\\"`, `"C:/"`, `"\\\\?\\C:"`, and `"\\\\.\\C:\\"`.
pub fn normalize_volume(input: &str) -> Result<String, ProtocolError> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .or_else(|| trimmed.strip_prefix("//?/"))
        .or_else(|| trimmed.strip_prefix("//./"))
        .unwrap_or(trimmed);

    let without_trailing_sep = stripped.trim_end_matches(['\\', '/']);
    let bytes = without_trailing_sep.as_bytes();

    let letter = match bytes {
        [drive] if drive.is_ascii_alphabetic() => (*drive as char).to_ascii_uppercase(),
        [drive, b':'] if drive.is_ascii_alphabetic() => (*drive as char).to_ascii_uppercase(),
        _ => {
            return Err(ProtocolError::InvalidVolume {
                input: input.to_string(),
            });
        }
    };

    Ok(format!("{letter}:"))
}

/// Normalizes a Windows path before hashing with `xxh3_64` according to the V1 contract:
/// - Strips extended-length prefix (`\\?\` / `//?/`) when targeting a drive path
/// - Replaces `/` with `\` and collapses redundant internal separators
/// - Removes trailing `\` so volume roots become `"c:"`
/// - Converts characters to lowercase
pub fn normalize_path_for_hash(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let replaced = trimmed.replace('/', "\\");
    let stripped = if let Some(rest) = replaced.strip_prefix(r"\\?\") {
        // Keep `\\?\UNC\server\share` as `\\server\share`, otherwise strip `\\?\`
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

    let without_trailing = if is_unc && collapsed == r"\\" {
        collapsed.as_str()
    } else {
        collapsed.trim_end_matches('\\')
    };

    without_trailing.to_lowercase()
}

/// Computes the canonical `xxh3_64` path hash over [`normalize_path_for_hash`].
///
/// Guarantees a non-zero output by remapping `0` to [`ZERO_HASH_FALLBACK`] (`1`),
/// reserving `0` exclusively for [`ROOT_PARENT_HASH`].
pub fn compute_path_hash(path: &str) -> u64 {
    let normalized = normalize_path_for_hash(path);
    compute_normalized_path_hash(&normalized)
}

/// Computes the canonical `xxh3_64` path hash directly from a path already normalized via
/// [`normalize_path_for_hash`], avoiding redundant allocations in hot tree-classification loops.
#[inline]
pub fn compute_normalized_path_hash(normalized_path: &str) -> u64 {
    remap_zero_hash(xxh3_64(normalized_path.as_bytes()))
}

/// Remaps a zero hash to [`ZERO_HASH_FALLBACK`] so `0` remains reserved for `parent_hash`.
#[inline]
pub const fn remap_zero_hash(raw_hash: u64) -> u64 {
    if raw_hash == ROOT_PARENT_HASH {
        ZERO_HASH_FALLBACK
    } else {
        raw_hash
    }
}

/// Bit-preserving cast from `u64` hash to SQLite `INTEGER` (`i64`).
#[inline]
pub const fn hash_u64_to_i64(hash: u64) -> i64 {
    hash as i64
}

/// Bit-preserving cast from SQLite `INTEGER` (`i64`) back to `u64` hash.
#[inline]
pub const fn hash_i64_to_u64(hash: i64) -> u64 {
    hash as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_volume_handles_common_windows_forms() {
        assert_eq!(normalize_volume("c").unwrap(), "C:");
        assert_eq!(normalize_volume("C:").unwrap(), "C:");
        assert_eq!(normalize_volume(r"c:\").unwrap(), "C:");
        assert_eq!(normalize_volume("d:/").unwrap(), "D:");
        assert_eq!(normalize_volume(r"\\?\e:\").unwrap(), "E:");
        assert_eq!(normalize_volume(r"\\.\f:").unwrap(), "F:");
    }

    #[test]
    fn normalize_volume_rejects_invalid_inputs() {
        assert!(normalize_volume("").is_err());
        assert!(normalize_volume("1:").is_err());
        assert!(normalize_volume("CD:").is_err());
        assert!(normalize_volume(r"C:\Users").is_err());
        assert!(normalize_volume(r"\\server\share").is_err());
    }

    #[test]
    fn normalize_path_for_hash_follows_v1_contract() {
        assert_eq!(normalize_path_for_hash(r"C:\"), "c:");
        assert_eq!(normalize_path_for_hash("C:/"), "c:");
        assert_eq!(normalize_path_for_hash("c:"), "c:");
        assert_eq!(
            normalize_path_for_hash(r"C:\Users\Foo\AppData\"),
            r"c:\users\foo\appdata"
        );
        assert_eq!(
            normalize_path_for_hash("C:/Users//Foo/AppData///"),
            r"c:\users\foo\appdata"
        );
        assert_eq!(
            normalize_path_for_hash(r"\\?\C:\Users\Foo\"),
            r"c:\users\foo"
        );
        assert_eq!(
            normalize_path_for_hash(r"\\?\UNC\Server\Share\Sub\"),
            r"\\server\share\sub"
        );
    }

    #[test]
    fn path_hash_is_deterministic_and_equivalent_across_spellings() {
        let h1 = compute_path_hash(r"C:\Users\Dev\AppData\Local\uv\cache\");
        let h2 = compute_path_hash("c:/users/dev/appdata/local/uv/cache");
        let h3 = compute_path_hash(r"\\?\C:\Users\Dev\AppData\Local\uv\cache");
        assert_eq!(h1, h2);
        assert_eq!(h2, h3);
        assert_ne!(h1, ROOT_PARENT_HASH);

        let root1 = compute_path_hash("C:");
        let root2 = compute_path_hash(r"c:\");
        assert_eq!(root1, root2);
        assert_ne!(root1, ROOT_PARENT_HASH);
    }

    #[test]
    fn zero_hash_is_remapped_and_sqlite_bitcast_roundtrips() {
        assert_eq!(remap_zero_hash(0), ZERO_HASH_FALLBACK);
        assert_eq!(remap_zero_hash(42), 42);

        for value in [
            0_u64,
            1,
            42,
            i64::MAX as u64,
            (i64::MAX as u64) + 1,
            u64::MAX,
        ] {
            let as_i64 = hash_u64_to_i64(value);
            assert_eq!(hash_i64_to_u64(as_i64), value);
        }
    }
}
