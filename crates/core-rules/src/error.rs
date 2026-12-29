use std::fmt;
use std::path::PathBuf;

use crate::blacklist::ProtectedPathKind;

/// Errors produced while loading, validating, expanding, or compiling DiskPulse rules.
#[derive(Debug)]
pub enum RuleError {
    /// Filesystem I/O failure when reading rule files or directories.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// YAML syntax or schema deserialization failure.
    YamlParse {
        origin: Option<PathBuf>,
        message: String,
    },
    /// Semantic validation failure on a rule definition.
    Validation {
        rule_id: String,
        origin: Option<PathBuf>,
        reason: String,
    },
    /// Two rules in the same rule set declare the same `id`.
    DuplicateRuleId {
        rule_id: String,
        first_origin: Option<PathBuf>,
        second_origin: Option<PathBuf>,
    },
    /// Recursive `%VAR%` expansion exceeded maximum depth or formed a cycle.
    EnvExpansionCycle { template: String, var_name: String },
    /// Rule defines a forbidden destructive or Junction action against an engine-protected path.
    BlacklistViolation {
        rule_id: String,
        action_kind: &'static str,
        path: String,
        protected_kind: ProtectedPathKind,
    },
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "I/O error reading rule path '{}': {source}", path.display())
            }
            Self::YamlParse { origin, message } => match origin {
                Some(path) => write!(f, "YAML parse error in '{}': {message}", path.display()),
                None => write!(f, "YAML parse error: {message}"),
            },
            Self::Validation {
                rule_id,
                origin,
                reason,
            } => match origin {
                Some(path) => write!(
                    f,
                    "invalid rule '{rule_id}' in '{}': {reason}",
                    path.display()
                ),
                None => write!(f, "invalid rule '{rule_id}': {reason}"),
            },
            Self::DuplicateRuleId {
                rule_id,
                first_origin,
                second_origin,
            } => write!(
                f,
                "duplicate rule id '{rule_id}' (first: {:?}, second: {:?})",
                first_origin, second_origin
            ),
            Self::EnvExpansionCycle { template, var_name } => write!(
                f,
                "environment variable expansion cycle detected for '%{var_name}%' in template '{template}'"
            ),
            Self::BlacklistViolation {
                rule_id,
                action_kind,
                path,
                protected_kind,
            } => write!(
                f,
                "rule '{rule_id}' violates protected blacklist ({protected_kind:?}): action '{action_kind}' is forbidden on '{path}'"
            ),
        }
    }
}

impl std::error::Error for RuleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
