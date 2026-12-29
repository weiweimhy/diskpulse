use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use core_mft::{
    build_tree_from_mft, DataStream, DirectoryTree, FileNameAttr, FileNameNamespace, FileReference,
    MftRecord, FILE_ATTR_DIRECTORY, FILE_ATTR_RECALL_ON_DATA_ACCESS, FRN_ROOT_DIR,
};
use core_rules::{
    detect_orphan_leftovers, parse_rules_yaml, profile_directory_with_verifier, AppxPackageEntry,
    AppxSource, AuthenticodeInfo, CompiledRuleEngine, EnvContext, InstalledSoftwareInventory,
    MatchOrigin, OrphanConfidence, OrphanConfig, OrphanContainerKind, ProfileConfig,
    ProtectedBlacklist, RiskLevel, RuleAction, RuleCategory, RuleSet, RuleSource, SignatureStatus,
    SignatureVerifier, UninstallEntry, UninstallSource,
};

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const MS_PER_DAY: i64 = 86_400_000;
/// Reference timestamp: 2026-12-01 00:00:00 UTC in Unix ms.
const REF_NOW_MS: i64 = 1_796_083_200_000;

fn unix_ms_to_filetime(unix_ms: i64) -> u64 {
    if unix_ms <= 0 {
        return 0;
    }
    FILETIME_UNIX_EPOCH_TICKS + (unix_ms as u64) * 10_000
}

struct TimedSyntheticTreeBuilder {
    next_frn: u64,
    records: Vec<MftRecord>,
}

impl TimedSyntheticTreeBuilder {
    fn new() -> Self {
        Self {
            next_frn: 100,
            records: Vec::new(),
        }
    }

    fn add_dir(&mut self, parent_frn: u64, name: &str, modified_ms: i64) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        let ft = unix_ms_to_filetime(modified_ms);
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: ft,
            modified_time: ft,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: ft,
                modified_time: ft,
                mft_modified_time: ft,
                accessed_time: ft,
                allocated_size: 0,
                real_size: 0,
                flags: FILE_ATTR_DIRECTORY,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: Vec::new(),
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });
        frn
    }

    fn add_file(
        &mut self,
        parent_frn: u64,
        name: &str,
        allocated_bytes: u64,
        modified_ms: i64,
    ) -> u64 {
        self.add_file_with_attrs(
            parent_frn,
            name,
            allocated_bytes,
            allocated_bytes,
            modified_ms,
            0,
        )
    }

    fn add_file_with_attrs(
        &mut self,
        parent_frn: u64,
        name: &str,
        allocated_bytes: u64,
        logical_bytes: u64,
        modified_ms: i64,
        file_attributes: u32,
    ) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        let ft = unix_ms_to_filetime(modified_ms);
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes,
            created_time: ft,
            modified_time: ft,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: ft,
                modified_time: ft,
                mft_modified_time: ft,
                accessed_time: ft,
                allocated_size: allocated_bytes,
                real_size: logical_bytes,
                flags: file_attributes,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: vec![DataStream {
                name: String::new(),
                is_resident: false,
                is_compressed: false,
                is_sparse: false,
                compression_unit: 0,
                allocated_size: allocated_bytes,
                logical_size: logical_bytes,
            }],
            allocated_size: allocated_bytes,
            logical_size: logical_bytes,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });
        frn
    }

    fn add_hardlinked_file(
        &mut self,
        first_parent_frn: u64,
        first_name: &str,
        second_parent_frn: u64,
        second_name: &str,
        allocated_bytes: u64,
        modified_ms: i64,
    ) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        let ft = unix_ms_to_filetime(modified_ms);
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: 0,
            created_time: ft,
            modified_time: ft,
            hard_link_count: 2,
            reparse_tag: None,
            names: vec![
                FileNameAttr {
                    parent_ref: FileReference::from_parts(first_parent_frn, 1),
                    created_time: ft,
                    modified_time: ft,
                    mft_modified_time: ft,
                    accessed_time: ft,
                    allocated_size: allocated_bytes,
                    real_size: allocated_bytes,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: first_name.to_string(),
                },
                FileNameAttr {
                    parent_ref: FileReference::from_parts(second_parent_frn, 1),
                    created_time: ft,
                    modified_time: ft,
                    mft_modified_time: ft,
                    accessed_time: ft,
                    allocated_size: allocated_bytes,
                    real_size: allocated_bytes,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: second_name.to_string(),
                },
            ],
            streams: vec![DataStream {
                name: String::new(),
                is_resident: false,
                is_compressed: false,
                is_sparse: false,
                compression_unit: 0,
                allocated_size: allocated_bytes,
                logical_size: allocated_bytes,
            }],
            allocated_size: allocated_bytes,
            logical_size: allocated_bytes,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });
        frn
    }

    fn build(self, volume: &str) -> DirectoryTree {
        build_tree_from_mft(volume, &self.records).expect("build synthetic tree")
    }
}

struct MockSignatureVerifier {
    by_lower_path: HashMap<String, AuthenticodeInfo>,
}

impl MockSignatureVerifier {
    fn new() -> Self {
        Self {
            by_lower_path: HashMap::new(),
        }
    }

    fn insert(mut self, path: &str, status: SignatureStatus, signer: Option<&str>) -> Self {
        let lower = path.to_ascii_lowercase();
        self.by_lower_path.insert(
            lower,
            AuthenticodeInfo {
                target_path: path.to_string(),
                status,
                signer: signer.map(str::to_string),
                issuer: signer.map(|_| "Mock Root CA".to_string()),
                is_catalog_signed: false,
                trust_error_code: None,
            },
        );
        self
    }
}

impl SignatureVerifier for MockSignatureVerifier {
    fn verify_file(&self, path: &Path) -> AuthenticodeInfo {
        let key = path.to_string_lossy().to_ascii_lowercase();
        self.by_lower_path
            .get(&key)
            .cloned()
            .unwrap_or_else(|| AuthenticodeInfo {
                target_path: path.to_string_lossy().into_owned(),
                status: SignatureStatus::Unsigned,
                signer: None,
                issuer: None,
                is_catalog_signed: false,
                trust_error_code: None,
            })
    }
}

fn sample_inventory() -> InstalledSoftwareInventory {
    InstalledSoftwareInventory::from_entries(
        vec![
            UninstallEntry {
                registry_key: "Cursor".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("Cursor".to_string()),
                publisher: Some("Anysphere Inc.".to_string()),
                install_location: Some(r"C:\Users\Alice\AppData\Local\Programs\cursor".to_string()),
                uninstall_string: Some(
                    r#""C:\Users\Alice\AppData\Local\Programs\cursor\unins000.exe""#.to_string(),
                ),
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
        vec![
            AppxPackageEntry {
                package_full_name: "CanonicalGroupLimited.Ubuntu_2204.3.63.0_x64__79rhkp1fndgsc"
                    .to_string(),
                package_name: "CanonicalGroupLimited.Ubuntu".to_string(),
                package_family_name: "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc".to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("Ubuntu".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\CanonicalGroupLimited.Ubuntu_2204.3.63.0_x64__79rhkp1fndgsc"
                        .to_string(),
                ),
            },
        ],
    )
}

#[test]
fn detects_uninstall_and_appx_orphans_with_staleness_and_blacklist_guards() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let bl = ProtectedBlacklist::from_env(&env);
    let inv = sample_inventory();

    let old_120d = REF_NOW_MS - 120 * MS_PER_DAY;
    let old_45d = REF_NOW_MS - 45 * MS_PER_DAY;
    let recent_5d = REF_NOW_MS - 5 * MS_PER_DAY;

    let mut tb = TimedSyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users", old_45d);
    let alice = tb.add_dir(users, "Alice", old_45d);
    let appdata = tb.add_dir(alice, "AppData", old_45d);
    let local = tb.add_dir(appdata, "Local", old_45d);
    let roaming = tb.add_dir(appdata, "Roaming", old_45d);
    let program_data = tb.add_dir(FRN_ROOT_DIR, "ProgramData", old_45d);
    let program_files = tb.add_dir(FRN_ROOT_DIR, "Program Files", old_45d);

    // 1. Installed app -> MUST NOT be flagged.
    let cursor = tb.add_dir(local, "Cursor", old_120d);
    tb.add_file(cursor, "state.dat", 30 * 1024 * 1024, old_120d);

    // 2. Installed via Publisher/InstallLocation -> MUST NOT be flagged.
    let tencent = tb.add_dir(roaming, "Tencent", old_120d);
    tb.add_file(tencent, "cache.bin", 25 * 1024 * 1024, old_120d);

    // 3. Built-in OS / driver folder -> MUST NOT be flagged.
    let nvidia = tb.add_dir(local, "NVIDIA", old_120d);
    tb.add_file(nvidia, "shader.bin", 50 * 1024 * 1024, old_120d);

    // 4. Recently modified unknown app (active portable tool) -> MUST NOT be flagged.
    let active_portable = tb.add_dir(local, "ActiveUnknownTool", recent_5d);
    tb.add_file(active_portable, "index.db", 20 * 1024 * 1024, recent_5d);

    // 5. High-confidence stale orphan under AppData\Local (120d old, no exe, pure cache files) -> MUST be Safe.
    let legacy_editor = tb.add_dir(local, "LegacyEditor", old_120d);
    tb.add_file(legacy_editor, "old_cache.bin", 40 * 1024 * 1024, old_120d);

    // 6. Medium-confidence stale orphan under ProgramData (45d old, no exe) -> MUST be flagged.
    let old_agent = tb.add_dir(program_data, "OldBackupAgent", old_45d);
    tb.add_file(old_agent, "archive.dat", 12 * 1024 * 1024, old_45d);

    // 7. Program Files with active `.exe` -> skipped by portable guard.
    let portable_pf = tb.add_dir(program_files, "PortableUtility", old_120d);
    tb.add_file(portable_pf, "portable.exe", 15 * 1024 * 1024, old_120d);

    // 8. Program Files leftover WITHOUT `.exe` -> MUST be flagged.
    let removed_pf = tb.add_dir(program_files, "RemovedSuite", old_120d);
    tb.add_file(removed_pf, "leftover.log", 18 * 1024 * 1024, old_120d);

    // 9. Appx Packages container: installed, Windows system inbox, and uninstalled third-party orphan.
    let packages = tb.add_dir(local, "Packages", old_45d);
    let ubuntu_pkg = tb.add_dir(
        packages,
        "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc",
        old_120d,
    );
    tb.add_file(ubuntu_pkg, "ext4.vhdx", 100 * 1024 * 1024, old_120d);

    let win_inbox_pkg = tb.add_dir(
        packages,
        "Microsoft.Windows.ShellExperienceHost_cw5n1h2txyewy",
        old_120d,
    );
    tb.add_file(win_inbox_pkg, "cache.dat", 15 * 1024 * 1024, old_120d);

    let orphan_appx = tb.add_dir(packages, "LegacyVendor.OldStoreApp_1234567890abc", old_45d);
    tb.add_file(orphan_appx, "userdata.db", 25 * 1024 * 1024, old_45d);

    let tree = tb.build("C:");
    let cfg = OrphanConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..OrphanConfig::default()
    };

    let orphans = detect_orphan_leftovers(&tree, &env, &bl, &inv, &cfg, None);
    let found_names: Vec<&str> = orphans
        .iter()
        .map(|m| m.evidence.app_folder_name.as_str())
        .collect();
    assert_eq!(
        found_names,
        vec![
            "LegacyEditor",
            "LegacyVendor.OldStoreApp_1234567890abc",
            "RemovedSuite",
            "OldBackupAgent",
        ],
        "expected exact deterministic set of orphan matches ordered by bytes DESC"
    );

    // Verify LegacyEditor (High confidence, Safe, Quarantine).
    let legacy = &orphans[0];
    assert_eq!(legacy.category, RuleCategory::Orphan);
    assert_eq!(legacy.risk_level, RiskLevel::Safe);
    assert_eq!(legacy.evidence.container, OrphanContainerKind::LocalAppData);
    assert_eq!(legacy.evidence.confidence, OrphanConfidence::High);
    assert_eq!(legacy.evidence.days_since_modified, Some(120));
    assert!(matches!(legacy.actions[0], RuleAction::Quarantine { .. }));

    // Verify Appx orphan strictly obeys ProtectedBlacklist: NO Quarantine and NO Migrate!
    let appx = &orphans[1];
    assert_eq!(appx.evidence.container, OrphanContainerKind::AppxPackages);
    assert_eq!(appx.evidence.confidence, OrphanConfidence::High);
    assert_eq!(appx.risk_level, RiskLevel::Command);
    assert!(
        bl.check_delete_forbidden(&appx.path).is_some(),
        "Appx container path must be recognized as protected"
    );
    assert!(
        appx.actions.iter().all(|a| !matches!(
            a,
            RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
        )),
        "Protected Appx orphan must NEVER carry Quarantine or Migrate actions"
    );

    // Verify OldBackupAgent (Medium confidence because 45d < 90d -> excluded from 🟢 Safe batch).
    let backup = &orphans[3];
    assert_eq!(backup.evidence.container, OrphanContainerKind::ProgramData);
    assert_eq!(backup.evidence.confidence, OrphanConfidence::Medium);
    assert_eq!(backup.risk_level, RiskLevel::Migrate);
    assert_eq!(backup.evidence.days_since_modified, Some(45));

    // Empty inventory safety guard: never flag anything when inventory is empty.
    let empty_inv = InstalledSoftwareInventory::default();
    assert!(detect_orphan_leftovers(&tree, &env, &bl, &empty_inv, &cfg, None).is_empty());
}

#[test]
fn engine_classify_tree_with_inventory_respects_yaml_and_fingerprint_precedence() {
    let yaml = r#"
id: custom-known-tool-cache
name: KnownTool 缓存
category: ai_dev
risk_level: safe
match:
  paths:
    - "%LOCALAPPDATA%\\KnownCustomTool\\cache"
explain:
  summary: "已知工具缓存目录"
  impact: "清空仅重建缓存"
actions:
  - type: quarantine
    label: "移入隔离区"
"#;

    let loaded = parse_rules_yaml(yaml, RuleSource::Builtin, None).expect("parse yaml");
    let rule_set = RuleSet::from_loaded(loaded).expect("build rule set");

    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(rule_set, env).expect("compile engine");
    let inv = sample_inventory();
    let old_100d = REF_NOW_MS - 100 * MS_PER_DAY;

    let mut tb = TimedSyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users", old_100d);
    let alice = tb.add_dir(users, "Alice", old_100d);
    let appdata = tb.add_dir(alice, "AppData", old_100d);
    let local = tb.add_dir(appdata, "Local", old_100d);

    // 1. KnownCustomTool has a child matched by YAML -> parent KnownCustomTool MUST NOT become an orphan.
    let known_tool = tb.add_dir(local, "KnownCustomTool", old_100d);
    let known_cache = tb.add_dir(known_tool, "cache", old_100d);
    tb.add_file(known_cache, "blob.bin", 30 * 1024 * 1024, old_100d);

    // 2. UnknownLogs matched by Logs & Crash Dumps fingerprint -> MUST NOT be double-reported as orphan.
    let unknown_logs = tb.add_dir(local, "UnknownLogs", old_100d);
    tb.add_file(unknown_logs, "crash.dmp", 80 * 1024 * 1024, old_100d);
    tb.add_file(unknown_logs, "app.log", 20 * 1024 * 1024, old_100d);

    // 3. Genuine uninstalled stale leftover -> classified as OrphanLeftover.
    let ghost_app = tb.add_dir(local, "GhostLegacyApp", old_100d);
    tb.add_file(ghost_app, "data.sqlite", 22 * 1024 * 1024, old_100d);

    let tree = tb.build("C:");
    let cfg = OrphanConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..OrphanConfig::default()
    };

    let report = engine.classify_tree_with_inventory(&tree, &inv, &cfg);
    assert_eq!(report.yaml_match_count, 1);
    assert_eq!(report.fingerprint_match_count, 1);
    assert_eq!(report.orphan_match_count, 1);
    assert_eq!(report.items.len(), 3);

    let orphan_item = report
        .items
        .iter()
        .find(|i| matches!(i.origin, MatchOrigin::OrphanLeftover { .. }))
        .expect("orphan classification item");
    assert_eq!(
        orphan_item.path,
        r"C:\Users\Alice\AppData\Local\GhostLegacyApp"
    );
    assert_eq!(orphan_item.category, RuleCategory::Orphan);
    assert!(orphan_item.orphan_evidence.is_some());
}

#[test]
fn directory_profile_computes_top3_extensions_mtime_subdirs_and_associated_signer() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let bl = ProtectedBlacklist::from_env(&env);

    let t_30d = REF_NOW_MS - 30 * MS_PER_DAY;
    let t_2d = REF_NOW_MS - 2 * MS_PER_DAY;

    let mut tb = TimedSyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users", t_30d);
    let alice = tb.add_dir(users, "Alice", t_30d);
    let appdata = tb.add_dir(alice, "AppData", t_30d);
    let local = tb.add_dir(appdata, "Local", t_30d);

    let example_agent = tb.add_dir(local, "example-agent", t_30d);
    // Sibling executable in parent app folder (should be discovered when profiling `blobs`!).
    tb.add_file(example_agent, "agent.exe", 2 * 1024 * 1024, t_30d);
    tb.add_file(example_agent, "uninstall.exe", 512 * 1024, t_30d);

    let blobs = tb.add_dir(example_agent, "blobs", t_30d);
    let cache_dir = tb.add_dir(blobs, "cache", t_30d);
    let snapshots_dir = tb.add_dir(blobs, "snapshots", t_30d);
    let deep_dir = tb.add_dir(snapshots_dir, "v1", t_30d);

    // 62% .tar.zst (620 MB), 24% .log (240 MB), 10% .sqlite (100 MB), 4% .txt (40 MB) -> total 1000 MB.
    tb.add_file(cache_dir, "layer.tar.zst", 620 * 1024 * 1024, t_30d);
    tb.add_file(snapshots_dir, "trace.log", 240 * 1024 * 1024, t_30d);
    // Deeply nested file updated 2 days ago should bubble up as latest_modified_ms!
    tb.add_file(deep_dir, "meta.sqlite", 100 * 1024 * 1024, t_2d);
    tb.add_file(blobs, "readme.txt", 40 * 1024 * 1024, t_30d);

    // Cloud placeholder (0 physical bytes) and secondary hard-link duplicate must NOT inflate extension totals!
    tb.add_file_with_attrs(
        blobs,
        "cloud_huge.iso",
        500 * 1024 * 1024,
        500 * 1024 * 1024,
        t_30d,
        FILE_ATTR_RECALL_ON_DATA_ACCESS,
    );
    tb.add_hardlinked_file(
        cache_dir,
        "shared_primary.bin",
        snapshots_dir,
        "shared_alias.bin",
        0,
        t_30d,
    );

    let tree = tb.build("C:");
    let blobs_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Local\example-agent\blobs")
        .expect("find blobs node");

    let verifier = MockSignatureVerifier::new().insert(
        r"C:\Users\Alice\AppData\Local\example-agent\agent.exe",
        SignatureStatus::Verified,
        Some("Example AI Labs, Inc."),
    );

    let cfg = ProfileConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..ProfileConfig::default()
    };

    let profile = profile_directory_with_verifier(&tree, blobs_id, Some(&bl), &cfg, &verifier)
        .expect("profile directory");

    assert!(
        !profile.file_contents_read,
        "must never read user file contents"
    );
    assert_eq!(profile.latest_modified_ms, t_2d);
    assert_eq!(profile.last_modified_days_ago, Some(2));
    assert_eq!(profile.extensions_top.len(), 3);
    assert_eq!(
        profile.formatted_extensions_top(),
        vec![".tar.zst (62%)", ".log (24%)", ".sqlite (10%)"]
    );
    assert_eq!(profile.other_extensions_bytes, 40 * 1024 * 1024);

    // Depth-2 subdirs ordered by allocated bytes DESC: cache (620M), snapshots (340M), snapshots\v1 (100M).
    assert_eq!(
        profile.depth2_subdirs,
        vec!["cache", "snapshots", r"snapshots\v1"]
    );

    // Parent app sibling `agent.exe` discovered & verified.
    assert_eq!(
        profile.associated_executable.as_deref(),
        Some(r"C:\Users\Alice\AppData\Local\example-agent\agent.exe")
    );
    assert_eq!(profile.signer_summary, "Example AI Labs, Inc.");
    assert_eq!(
        profile.authenticode.as_ref().map(|a| a.status),
        Some(SignatureStatus::Verified)
    );
}

#[test]
fn directory_profile_does_not_escape_into_structural_root_for_executables() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let bl = ProtectedBlacklist::from_env(&env);

    let mut tb = TimedSyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users", REF_NOW_MS);
    let alice = tb.add_dir(users, "Alice", REF_NOW_MS);
    let appdata = tb.add_dir(alice, "AppData", REF_NOW_MS);
    let local = tb.add_dir(appdata, "Local", REF_NOW_MS);
    // A stray exe directly inside `%LOCALAPPDATA%` must NOT be attributed to a sibling folder.
    tb.add_file(local, "stray_installer.exe", 5 * 1024 * 1024, REF_NOW_MS);
    let my_data = tb.add_dir(local, "PureDataFolder", REF_NOW_MS);
    tb.add_file(my_data, "notes.bin", 10 * 1024 * 1024, REF_NOW_MS);

    let tree = tb.build("C:");
    let data_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Local\PureDataFolder")
        .expect("find data dir");

    let verifier = MockSignatureVerifier::new().insert(
        r"C:\Users\Alice\AppData\Local\stray_installer.exe",
        SignatureStatus::Verified,
        Some("Wrong Publisher"),
    );

    let cfg = ProfileConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..ProfileConfig::default()
    };

    let profile = profile_directory_with_verifier(&tree, data_id, Some(&bl), &cfg, &verifier)
        .expect("profile data dir");
    assert_eq!(profile.associated_executable, None);
    assert_eq!(profile.authenticode, None);
    assert_eq!(profile.signer_summary, "no_executable");
}

#[cfg(windows)]
#[test]
fn windows_host_collects_real_uninstall_and_appx_inventory() {
    let inv = InstalledSoftwareInventory::collect_local();
    assert!(
        !inv.uninstall_entries.is_empty(),
        "expected non-empty Win32 Uninstall registry entries on real Windows host"
    );
    assert!(
        !inv.appx_packages.is_empty(),
        "expected non-empty Appx packages on real Windows host"
    );
    assert!(
        inv.appx_packages
            .iter()
            .all(|p| !p.package_name.is_empty() && !p.package_family_name.is_empty()),
        "every parsed Appx entry must have non-empty package_name and package_family_name"
    );
}

#[cfg(windows)]
#[test]
fn windows_host_verifies_signed_system_binary_and_unsigned_test_binary_offline() {
    use core_rules::verify_authenticode_offline;

    // 1. Real Windows signed binary (catalog-signed or embedded-signed): notepad.exe or cmd.exe.
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let candidate = PathBuf::from(&system_root).join(r"System32\cmd.exe");
    assert!(
        candidate.is_file(),
        "expected {} to exist",
        candidate.display()
    );

    let signed_info = verify_authenticode_offline(&candidate);
    assert_eq!(
        signed_info.status,
        SignatureStatus::Verified,
        "expected Windows System32\\cmd.exe to pass offline Authenticode verification: {signed_info:?}"
    );
    let signer = signed_info
        .signer
        .as_deref()
        .expect("expected signer name on Windows system binary");
    assert!(
        signer.to_ascii_lowercase().contains("microsoft"),
        "expected Microsoft signer on cmd.exe, got '{signer}'"
    );

    // 2. Current Rust test executable is locally compiled and unsigned.
    let test_exe = std::env::current_exe().expect("current test exe");
    let unsigned_info = verify_authenticode_offline(&test_exe);
    assert_eq!(
        unsigned_info.status,
        SignatureStatus::Unsigned,
        "expected local test binary to be Unsigned: {unsigned_info:?}"
    );
    assert_eq!(unsigned_info.signer_label(), "unsigned");

    // 3. Non-executable user file MUST be rejected without opening for Authenticode.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp_txt = std::env::temp_dir().join(format!(
        "diskpulse_sig_privacy_{}_{}.txt",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp_txt, b"sensitive user text").expect("write temp txt");
    let txt_info = verify_authenticode_offline(&tmp_txt);
    let _ = fs::remove_file(&tmp_txt);
    assert_eq!(txt_info.status, SignatureStatus::Error);
    assert_eq!(txt_info.signer, None);
}

#[test]
fn rev_r1_017_orphan_excludes_fingerprint_ancestors_and_downgrades_sensitive_data() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let bl = ProtectedBlacklist::from_env(&env);
    let inv = InstalledSoftwareInventory {
        uninstall_entries: vec![UninstallEntry {
            registry_key: "DummyInstalled".to_string(),
            display_name: Some("DummyInstalled".to_string()),
            publisher: None,
            install_location: Some(r"C:\Program Files\DummyInstalled".to_string()),
            uninstall_string: None,
            display_icon: None,
            is_system_component: false,
            source: UninstallSource::Hklm64,
        }],
        appx_packages: vec![],
        diagnostics: Default::default(),
    };

    let old_120d = REF_NOW_MS - 120 * MS_PER_DAY;
    let mut tb = TimedSyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users", old_120d);
    let alice = tb.add_dir(users, "Alice", old_120d);
    let appdata = tb.add_dir(alice, "AppData", old_120d);
    let local = tb.add_dir(appdata, "Local", old_120d);
    let roaming = tb.add_dir(appdata, "Roaming", old_120d);

    // 1. Unknown Electron app containing Chromium cache fingerprint + sensitive settings.json.
    //    Its parent (`UnknownElectronApp`) MUST be excluded from orphan detection because its
    //    child matched `StructuralFingerprint::ChromiumElectronCache`.
    let electron_app = tb.add_dir(local, "UnknownElectronApp", old_120d);
    let user_dir = tb.add_dir(electron_app, "User", old_120d);
    tb.add_file(user_dir, "settings.json", 4096, old_120d);
    let cache_cluster = tb.add_dir(electron_app, "Default", old_120d);
    let cache_data = tb.add_dir(cache_cluster, "Cache_Data", old_120d);
    tb.add_file(cache_data, "f_0001", 30 * 1024 * 1024, old_120d);
    let code_cache = tb.add_dir(cache_cluster, "Code Cache", old_120d);
    tb.add_file(code_cache, "v8.bin", 15 * 1024 * 1024, old_120d);
    let gpu_cache = tb.add_dir(cache_cluster, "GPUCache", old_120d);
    tb.add_file(gpu_cache, "data_0", 10 * 1024 * 1024, old_120d);

    // 2. 120-day stale AppData\Roaming folder containing game saves / SQLite DB (no .exe):
    //    MUST NOT be upgraded to High / RiskLevel::Safe!
    let game_saves = tb.add_dir(roaming, "OldIndieGame", old_120d);
    let saves_dir = tb.add_dir(game_saves, "Saves", old_120d);
    tb.add_file(saves_dir, "profile.sav", 25 * 1024 * 1024, old_120d);

    let db_tool = tb.add_dir(roaming, "PortableNotesTool", old_120d);
    tb.add_file(db_tool, "vault.db", 20 * 1024 * 1024, old_120d);

    let tree = tb.build("C:");
    let engine = CompiledRuleEngine::compile(RuleSet::default(), env.clone()).unwrap();
    let cfg = OrphanConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..OrphanConfig::default()
    };

    let report = engine.classify_tree_with_inventory(&tree, &inv, &cfg);

    // UnknownElectronApp MUST NOT be reported as an orphan (ancestor of StructuralFingerprint).
    assert!(
        !report.items.iter().any(|i| {
            i.path
                .eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\UnknownElectronApp")
                && matches!(i.origin, MatchOrigin::OrphanLeftover { .. })
        }),
        "ancestor of StructuralFingerprint-matched cache must be excluded from orphan detection"
    );

    // OldIndieGame & PortableNotesTool must be downgraded to Medium / Migrate (NEVER Safe).
    for sensitive_name in ["OldIndieGame", "PortableNotesTool"] {
        let m = report
            .items
            .iter()
            .find(|i| i.path.ends_with(sensitive_name))
            .unwrap_or_else(|| panic!("expected orphan entry for {sensitive_name}"));
        assert_eq!(
            m.risk_level,
            RiskLevel::Migrate,
            "{sensitive_name} with saves/db must be downgraded out of Safe batch cleanup"
        );
        assert_eq!(
            m.orphan_evidence.as_ref().unwrap().confidence,
            OrphanConfidence::Medium
        );
    }

    // Verify `bl` still untouched.
    assert!(bl.check_delete_forbidden(r"C:\Windows\System32").is_some());
}

#[test]
fn e1_2_orphan_detector_skips_anti_cheat_and_cloud_sync_directories() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let bl = ProtectedBlacklist::from_env(&env);
    let inv = InstalledSoftwareInventory {
        uninstall_entries: vec![UninstallEntry {
            registry_key: "DummyApp".to_string(),
            display_name: Some("Dummy Installed App".to_string()),
            publisher: Some("Example".to_string()),
            install_location: Some(r"C:\Program Files\DummyInstalled".to_string()),
            uninstall_string: None,
            display_icon: None,
            is_system_component: false,
            source: UninstallSource::Hklm64,
        }],
        appx_packages: vec![],
        diagnostics: Default::default(),
    };

    let old_120d = REF_NOW_MS - 120 * MS_PER_DAY;
    let mut tb = TimedSyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users", old_120d);
    let alice = tb.add_dir(users, "Alice", old_120d);
    let appdata = tb.add_dir(alice, "AppData", old_120d);
    let local = tb.add_dir(appdata, "Local", old_120d);
    let roaming = tb.add_dir(appdata, "Roaming", old_120d);
    let program_files = tb.add_dir(FRN_ROOT_DIR, "Program Files", old_120d);
    let program_files_x86 = tb.add_dir(FRN_ROOT_DIR, "Program Files (x86)", old_120d);
    let program_data = tb.add_dir(FRN_ROOT_DIR, "ProgramData", old_120d);

    // Anti-cheat directories (Spec 04 §3) MUST NEVER be flagged as orphans.
    for (parent, name) in [
        (program_files, "Riot Vanguard"),
        (program_files_x86, "EasyAntiCheat"),
        (program_data, "BattlEye"),
        (program_files, "AntiCheatExpert"),
    ] {
        let dir = tb.add_dir(parent, name, old_120d);
        tb.add_file(dir, "driver.dat", 30 * 1024 * 1024, old_120d);
    }

    // Cloud sync client / container directories MUST NEVER be flagged as orphans.
    for (parent, name) in [
        (local, "Dropbox"),
        (roaming, "iCloudDrive"),
        (local, "Google"),
        (local, "OneDrive"),
    ] {
        let dir = tb.add_dir(parent, name, old_120d);
        tb.add_file(dir, "sync.bin", 40 * 1024 * 1024, old_120d);
    }

    // Genuine stale orphan control sample to verify detection still works.
    let genuine = tb.add_dir(local, "UninstalledLegacyTool", old_120d);
    tb.add_file(genuine, "cache.bin", 25 * 1024 * 1024, old_120d);

    let tree = tb.build("C:");
    let cfg = OrphanConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..OrphanConfig::default()
    };

    let matches = detect_orphan_leftovers(&tree, &env, &bl, &inv, &cfg, None);
    let flagged_names: Vec<&str> = matches
        .iter()
        .map(|m| m.evidence.app_folder_name.as_str())
        .collect();
    assert_eq!(
        flagged_names,
        vec!["UninstalledLegacyTool"],
        "anti-cheat and cloud sync dirs must never be flagged as orphans; got {flagged_names:?}"
    );
}
