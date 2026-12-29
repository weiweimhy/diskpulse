//! Declarative YAML rule engine, Windows environment path expander, protected path blacklist,
//! Layer 1 generic structural fingerprints & orphan leftover detection, and Layer 2 local
//! directory structural profiling for DiskPulse.
//!
//! Implemented capabilities (P2.1 + P2.2):
//! - Declarative YAML rule schema (`RuleDefinition`, `RuleCategory`, `RiskLevel`, `RuleAction`)
//!   with strict field validation and zero arbitrary shell commands.
//! - File & directory rule loader supporting single-rule, sequence, and `{ rules: [...] }` YAML
//!   shapes plus user-rule overrides.
//! - Explicit, injectable Windows `%VAR%` path expansion (`EnvContext`) preventing elevated Helper
//!   account profile mismatches.
//! - Engine-level hardcoded protected blacklist compliance checks (`C:\Windows`, `WindowsApps`,
//!   `%LOCALAPPDATA%\Packages`, `System Volume Information`, `$Recycle.Bin`, OneDrive, WSL).
//! - Three generic structural fingerprints for unrecognized software:
//!   1. Chromium / Electron cache clusters (`Cache_Data`, `Code Cache`, `GPUCache`, `DawnCache`),
//!      strictly avoiding `User/settings.json` and credential databases (🟢 `Safe`).
//!   2. Local AI model weights (`.gguf` / `.safetensors` / `.ckpt` / `.onnx` > 70%)
//!      (🟠 `Migrate`, never `Safe`).
//!   3. Logs & crash dumps (`.log` / `.dmp` / `.tmp` > 85% and above volume threshold)
//!      (🟢 `Safe`).
//! - Windows Uninstall registry & Appx package inventory collection (`InstalledSoftwareInventory`)
//!   and conservative Layer 1 orphan leftover detection (`detect_orphan_leftovers`).
//! - Layer 2 offline local directory structural profiling (`DirectoryProfile`): Top 3 extensions
//!   by byte share, file/dir counts, depth-2 subdirs, latest subtree modification timestamp, and
//!   offline Win32 Authenticode verification (`WinAuthenticodeVerifier`) on associated PE binaries
//!   without ever reading user document contents.

pub mod attribution;
pub mod blacklist;
pub mod dormant;
pub mod duplicates;
pub mod engine;
pub mod env;
pub mod error;
pub mod fingerprint;
pub mod inventory;
pub mod loader;
pub mod orphan;
pub mod path_probes;
pub mod playbook;
pub mod profile;
pub mod redact;
pub mod schema;
pub mod signature;
pub mod uninstall_residue;
pub mod version_family;

pub use attribution::{
    AttributionConfidence, InstalledSoftwareEntity, SoftwareAttribution, SoftwareAttributionIndex,
    SoftwareInstallKind,
};
pub use blacklist::{
    is_diskpulse_quarantine_path, ProtectedBlacklist, ProtectedPathKind, StructuralContainerKind,
};
pub use dormant::{
    discover_dormant_artifacts, ActivityDegradeReason, ActivityTimeSource, ArtifactConfidence,
    ArtifactEvidence, ArtifactHardlinkInfo, ArtifactRoot, DormantDiscoveryConfig,
    DormantDiscoveryReport, ProjectActivity, ProjectEcosystem, DEFAULT_DORMANT_MIN_BYTES,
    DEFAULT_DORMANT_MIN_DAYS, DORMANT_DAY_PRESETS, MAX_FUTURE_CLOCK_SKEW_MS,
    SHARED_HARDLINK_WARNING,
};
pub use duplicates::{
    apply_retention_policy_to_group, apply_retention_policy_to_report,
    compute_partial_hash_from_slice, compute_sha256_hex_from_slice, discover_duplicate_files,
    discover_duplicate_files_with_progress_and_cancel, discover_duplicate_files_with_reader,
    discover_duplicate_files_with_system_scope, is_database_storage_dir,
    is_fixed_size_shard_filename, is_virtual_disk_or_db_file, validate_duplicate_selection,
    verify_primary_and_target_before_quarantine, verify_primary_and_target_with_reader,
    DuplicateDiscoveryConfig, DuplicateDiscoveryError, DuplicateDiscoveryProgress,
    DuplicateDiscoveryReport, DuplicateDiscoveryStage, DuplicateDiscoveryStats,
    DuplicateDispositionMode, DuplicateExclusionFilter, DuplicateFileEntry, DuplicateFileReadError,
    DuplicateFileReader, DuplicateGroup, DuplicatePreQuarantineCheck, DuplicateRetentionError,
    DuplicateRetentionPolicy, FullHashOutcome, LiveFileIdentity, OsDuplicateFileReader,
    PartialHashOutcome, ValidatedDuplicateGroupSelection, DEFAULT_DUPLICATE_MAX_GROUPS,
    DEFAULT_DUPLICATE_MIN_FILE_BYTES, DUPLICATE_FULL_HASH_BUFFER_BYTES,
    DUPLICATE_HARDLINK_MERGE_ALLOWED, DUPLICATE_PARTIAL_HASH_CHUNK_BYTES,
    DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES, ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
    MAX_DUPLICATE_MAX_GROUPS, MAX_DUPLICATE_MIN_FILE_BYTES, MIN_DUPLICATE_MAX_GROUPS,
    MIN_DUPLICATE_MIN_FILE_BYTES,
};
pub use engine::{
    CompileDiagnostics, CompiledRuleEngine, MatchOrigin, NodeClassification, RuleMatch,
    SkippedEnvPattern, TreeClassification, UnresolvedPattern,
};
pub use env::{EnvContext, ExpandedPath, PathExpansionOutcome};
pub use error::RuleError;
pub use fingerprint::{
    detect_fingerprint_for_node, detect_fingerprints_in_tree, FingerprintConfig,
    FingerprintEvidence, FingerprintKind, FingerprintMatch, DEFAULT_AI_WEIGHTS_MIN_BYTES,
    DEFAULT_AI_WEIGHTS_MIN_RATIO_PCT, DEFAULT_CHROMIUM_MIN_MARKERS, DEFAULT_LOGS_MIN_BYTES,
    DEFAULT_LOGS_MIN_RATIO_PCT,
};
pub use inventory::{
    is_valid_appx_publisher_id, parse_appx_package_full_name, split_package_family_name,
    AppxPackageEntry, AppxSource, InstalledSoftwareIndex, InstalledSoftwareInventory,
    InventoryDiagnostics, UninstallEntry, UninstallSource,
};
pub use loader::{
    load_rules_from_dir, load_rules_from_file, load_rules_with_user_overrides, parse_rules_yaml,
    scan_user_rules_dir, serialize_rules_yaml, LoadedRule, RuleSet, UserRuleFileEntry,
    UserRuleScanReport,
};
pub use orphan::{
    detect_orphan_leftovers, OrphanConfidence, OrphanConfig, OrphanContainerKind, OrphanEvidence,
    OrphanMatch, DEFAULT_ORPHAN_HIGH_CONFIDENCE_DAYS, DEFAULT_ORPHAN_MIN_BYTES,
    DEFAULT_ORPHAN_MIN_STALE_DAYS,
};
pub use path_probes::{
    parse_qq_user_data_info, parse_steam_library_vdf, parse_wechat_save_path,
    parse_weixin4_save_path, probe_dynamic_paths_with_sources, probe_local_dynamic_paths,
    DynamicPathBinding, DynamicPathHints, ProbeSources, MAX_PROBE_FILE_BYTES,
};
pub use playbook::{
    delete_playbook_from_dir, export_playbook_yaml_redacted, import_playbook_yaml,
    load_playbook_by_id, parse_and_validate_playbook_yaml, save_playbook_to_dir,
    scan_playbooks_dir, serialize_playbook_yaml, validate_playbook_definition,
    PlaybookDeleteResult, PlaybookError, PlaybookFileEntry, PlaybookParseWarning,
    PlaybookRecipeKind, PlaybookScanReport, UserPlaybookDefinition, UserPlaybookStep,
    ALL_PLAYBOOK_RECIPES, MAX_PLAYBOOK_DESCRIPTION_CHARS, MAX_PLAYBOOK_FILE_BYTES,
    MAX_PLAYBOOK_NAME_CHARS, MAX_PLAYBOOK_PARAM_DEPTH, MAX_PLAYBOOK_PARAM_KEYS, MAX_PLAYBOOK_STEPS,
    PLAYBOOK_SCHEMA_VERSION,
};
pub use profile::{
    extract_canonical_extension, profile_directory, profile_directory_with_verifier,
    DirectoryProfile, ExtensionShare, ProfileConfig, DEFAULT_PROFILE_MAX_DEPTH2_SUBDIRS,
    DEFAULT_PROFILE_MAX_EXECUTABLES_TO_PROBE, DEFAULT_PROFILE_MAX_EXE_SEARCH_DEPTH,
    DEFAULT_PROFILE_TOP_EXTENSIONS,
};
pub use redact::{redact_embedded_paths_in_text, redact_user_path, FORBIDDEN_SHELL_KEYS};
pub use schema::{
    is_safe_relative_subdir, is_valid_env_var_name, is_valid_rule_id, is_valid_template_id,
    validate_rule, RiskLevel, RuleAction, RuleCategory, RuleDefinition, RuleExplain, RuleMatchSpec,
    RuleSource,
};
pub use signature::{
    is_authenticode_target_extension, verify_authenticode_offline, AuthenticodeInfo,
    NoopSignatureVerifier, SignatureStatus, SignatureVerifier, WinAuthenticodeVerifier,
};
pub use uninstall_residue::{
    is_anti_cheat_residue_path, is_personal_document_filename, is_residue_executable_filename,
    review_uninstall_residue_in_tree, review_uninstall_residue_on_disk,
    review_uninstall_residue_with_probe, verify_software_uninstalled, BlockedResiduePath,
    DiskResidueFsProbe, MockResidueFsProbe, ResidueConfidence, ResidueContainerKind,
    ResidueFsProbe, ResiduePathStats, ResidueScanStatus, SharedVendorProtection,
    TreeResidueFsProbe, UninstallResidueCandidate, UninstallResidueReviewReport,
    UninstallStillPresentMatch, UninstallVerificationResult, UninstallWatchTarget,
    DEFAULT_RESIDUE_MAX_WALK_DEPTH, DEFAULT_RESIDUE_MAX_WALK_FILES,
    UNINSTALL_RESIDUE_ANTI_CHEAT_SEGMENTS, UNINSTALL_RESIDUE_EXECUTABLE_EXTENSIONS,
    UNINSTALL_RESIDUE_PERSONAL_DOC_EXTENSIONS,
};
pub use version_family::{
    collect_local_version_signals, collect_uninstall_display_versions, discover_version_families,
    parse_jetbrains_toolbox_history, parse_rustup_settings_toml, parse_visual_elements_manifest,
    ToolboxVersionSignal, UninstallVersionRecord, VersionConfidence, VersionEntryDisposition,
    VersionFamily, VersionFamilyActiveSignals, VersionFamilyDiscoveryConfig,
    VersionFamilyDiscoveryReport, VersionFamilyKind, VersionMember, VersionProtectionSignal,
    DEFAULT_JETBRAINS_RECENT_PROTECT_DAYS, DEFAULT_SDK_RECENT_PROTECT_DAYS,
    DEFAULT_VERSION_FAMILY_MIN_BYTES,
};
