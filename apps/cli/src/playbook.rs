//! Unified Spec 10 §8.2 YAML playbook engine facade for `diskpulse-cli.exe`.
//!
//! Delegates 100% of YAML parsing, anti-bomb lexical pre-checking, bounded deserialization,
//! per-recipe parameter whitelisting, control-character blocking, and canonical directory
//! containment to the single authoritative engine in [`core_rules::playbook`].

use core_actions::autopilot_exit_codes;
pub use core_rules::playbook::{
    load_playbook_by_id, parse_and_validate_playbook_yaml, scan_playbooks_dir, PlaybookError,
    PlaybookFileEntry, PlaybookParseWarning, PlaybookRecipeKind, PlaybookScanReport,
    UserPlaybookDefinition, UserPlaybookStep, MAX_PLAYBOOK_FILE_BYTES, MAX_PLAYBOOK_STEPS,
    PLAYBOOK_SCHEMA_VERSION,
};

/// Maps a [`PlaybookError`] deterministically to the CLI exit code contract (`0..=5`):
/// - Security / schema / parameter / containment violations -> `3` (`POLICY_OR_GUARD_DENIED`)
/// - Missing playbook or I/O failure -> `1` (`INTERNAL_ERROR`)
pub const fn playbook_error_to_cli_exit_code(err: &PlaybookError) -> i32 {
    match err {
        PlaybookError::SizeLimitExceeded { .. }
        | PlaybookError::SymlinkOrContainment(_)
        | PlaybookError::SchemaViolation(_)
        | PlaybookError::ForbiddenShellParam { .. }
        | PlaybookError::InvalidStepParam { .. }
        | PlaybookError::AlreadyExists(_) => autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
        PlaybookError::NotFound(_) | PlaybookError::Io(_) => autopilot_exit_codes::INTERNAL_ERROR,
    }
}
