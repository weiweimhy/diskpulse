use core_mft::{
    build_tree_from_mft, DataStream, DirectoryTree, FileNameAttr, FileNameNamespace, FileReference,
    MftRecord, FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
};
use core_rules::{
    parse_rules_yaml, AppxPackageEntry, AppxSource, AttributionConfidence, CompiledRuleEngine,
    EnvContext, InstalledSoftwareInventory, MatchOrigin, OrphanConfig, ProtectedBlacklist,
    ProtectedPathKind, RuleCategory, RuleSet, RuleSource, SoftwareAttribution,
    SoftwareAttributionIndex, SoftwareInstallKind, UninstallEntry, UninstallSource,
};

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const MS_PER_DAY: i64 = 86_400_000;
const REF_NOW_MS: i64 = 1_796_083_200_000;

fn unix_ms_to_filetime(unix_ms: i64) -> u64 {
    if unix_ms <= 0 {
        return 0;
    }
    FILETIME_UNIX_EPOCH_TICKS + (unix_ms as u64) * 10_000
}

struct TreeBuilder {
    next_frn: u64,
    records: Vec<MftRecord>,
}

impl TreeBuilder {
    fn new() -> Self {
        Self {
            next_frn: 200,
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

    fn add_file(&mut self, parent_frn: u64, name: &str, bytes: u64, modified_ms: i64) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        let ft = unix_ms_to_filetime(modified_ms);
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: 0x20,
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
                allocated_size: bytes,
                real_size: bytes,
                flags: 0x20,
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
                allocated_size: bytes,
                logical_size: bytes,
            }],
            allocated_size: bytes,
            logical_size: bytes,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });
        frn
    }

    fn build(self) -> DirectoryTree {
        build_tree_from_mft("C:", &self.records).unwrap()
    }
}

fn uninstall(
    key: &str,
    source: UninstallSource,
    display_name: Option<&str>,
    publisher: Option<&str>,
    install_location: Option<&str>,
) -> UninstallEntry {
    UninstallEntry {
        registry_key: key.to_string(),
        source,
        display_name: display_name.map(str::to_string),
        publisher: publisher.map(str::to_string),
        install_location: install_location.map(str::to_string),
        uninstall_string: None,
        display_icon: None,
        is_system_component: false,
    }
}

#[test]
fn six_level_priority_prevents_attribution_from_overriding_yaml_fingerprint_orphan_container_or_blacklist(
) {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let blacklist = ProtectedBlacklist::from_env(&env);

    let yaml = r#"
rules:
  - id: office-acme-cache
    name: AcmeStudio 缓存
    category: office
    risk_level: safe
    match:
      paths:
        - "%APPDATA%\\AcmeStudio\\Cache"
    explain:
      summary: "可重建缓存"
      impact: "无影响"
    actions:
      - type: quarantine
        label: "清理缓存"
"#;
    let rule_set =
        RuleSet::from_loaded(parse_rules_yaml(yaml, RuleSource::Builtin, None).unwrap()).unwrap();
    let engine = CompiledRuleEngine::compile(rule_set, env.clone()).unwrap();

    let inv = InstalledSoftwareInventory::from_entries(
        vec![
            uninstall(
                "AcmeStudio",
                UninstallSource::Hklm64,
                Some("AcmeStudio"),
                Some("Acme Corp."),
                Some(r"C:\Program Files\AcmeStudio"),
            ),
            uninstall(
                "MyLogApp",
                UninstallSource::Hkcu,
                Some("MyLogApp"),
                Some("LogMaker"),
                None,
            ),
        ],
        vec![AppxPackageEntry {
            package_full_name: "Contoso.NoteApp_1.0.0.0_x64__8wekyb3d8bbwe".to_string(),
            package_name: "Contoso.NoteApp".to_string(),
            package_family_name: "Contoso.NoteApp_8wekyb3d8bbwe".to_string(),
            source: AppxSource::UserRepository,
            display_name: Some("Contoso NoteApp".to_string()),
            install_location: None,
        }],
    );

    let recent_ms = REF_NOW_MS - 2 * MS_PER_DAY;
    let stale_ms = REF_NOW_MS - 120 * MS_PER_DAY;

    let mut b = TreeBuilder::new();
    let users = b.add_dir(FRN_ROOT_DIR, "Users", recent_ms);
    let alice = b.add_dir(users, "Alice", recent_ms);
    let appdata = b.add_dir(alice, "AppData", recent_ms);
    let roaming = b.add_dir(appdata, "Roaming", recent_ms);
    let local = b.add_dir(appdata, "Local", recent_ms);

    // 1. YAML rule hit: `%APPDATA%\AcmeStudio\Cache` (Level 1) + parent `%APPDATA%\AcmeStudio` (Level 6)
    let acme_roaming = b.add_dir(roaming, "AcmeStudio", recent_ms);
    let acme_cache = b.add_dir(acme_roaming, "Cache", recent_ms);
    b.add_file(acme_cache, "c.bin", 2 * 1024 * 1024, recent_ms);

    // 2. StructuralFingerprint hit (Level 2): logs-only directory > 100 MiB under `%LOCALAPPDATA%\MyLogApp`
    let my_log_app = b.add_dir(local, "MyLogApp", recent_ms);
    b.add_file(my_log_app, "app.log", 120 * 1024 * 1024, recent_ms);

    // 3. OrphanLeftover hit (Level 3): stale uninstalled app > 5 MiB under `%LOCALAPPDATA%\OldGhostApp`
    let old_ghost = b.add_dir(local, "OldGhostApp", stale_ms);
    b.add_file(old_ghost, "leftover.bin", 12 * 1024 * 1024, stale_ms);

    // 4. ProtectedBlacklist paths (Level 5): Windows.old, Dropbox, iCloudDrive, DriveFS
    let win_old = b.add_dir(FRN_ROOT_DIR, "Windows.old", stale_ms);
    let win_old_app = b.add_dir(win_old, "AcmeStudio", stale_ms);
    b.add_file(win_old_app, "x.dll", 1024, stale_ms);

    let dropbox = b.add_dir(alice, "Dropbox", recent_ms);
    let dropbox_app = b.add_dir(dropbox, "AcmeStudio", recent_ms);
    b.add_file(dropbox_app, "sync.dat", 1024, recent_ms);

    let icloud = b.add_dir(alice, "iCloudDrive", recent_ms);
    let icloud_app = b.add_dir(icloud, "AcmeStudio", recent_ms);
    b.add_file(icloud_app, "sync.dat", 1024, recent_ms);

    let google = b.add_dir(local, "Google", recent_ms);
    let drivefs = b.add_dir(google, "DriveFS", recent_ms);
    b.add_file(drivefs, "cache.db", 1024, recent_ms);

    // 5. Protected Appx container `%LOCALAPPDATA%\Packages\Contoso.NoteApp_8wekyb3d8bbwe`
    let packages = b.add_dir(local, "Packages", recent_ms);
    let contoso_pkg = b.add_dir(packages, "Contoso.NoteApp_8wekyb3d8bbwe", recent_ms);
    b.add_file(contoso_pkg, "state.db", 4 * 1024 * 1024, recent_ms);

    // 6. Standard Program Files ExactPath hit
    let pf = b.add_dir(FRN_ROOT_DIR, "Program Files", recent_ms);
    let pf_acme = b.add_dir(pf, "AcmeStudio", recent_ms);
    b.add_file(pf_acme, "acme.exe", 10 * 1024 * 1024, recent_ms);

    // 7. Documents app hit vs generic folder
    let docs = b.add_dir(alice, "Documents", recent_ms);
    let docs_acme = b.add_dir(docs, "AcmeStudio", recent_ms);
    b.add_file(docs_acme, "proj.dat", 1024, recent_ms);
    let docs_generic = b.add_dir(docs, "My Games", recent_ms);
    b.add_file(docs_generic, "save.dat", 1024, recent_ms);

    let tree = b.build();
    let orphan_cfg = OrphanConfig {
        now_unix_ms: Some(REF_NOW_MS),
        ..OrphanConfig::default()
    };
    let cls = engine.classify_tree_with_inventory(&tree, &inv, &orphan_cfg);

    // Verify Levels 1, 2, 3 actually fired in `TreeClassification`.
    let acme_cache_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\AcmeStudio\Cache")
        .unwrap();
    let my_log_app_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Local\MyLogApp")
        .unwrap();
    let old_ghost_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Local\OldGhostApp")
        .unwrap();

    assert!(cls
        .items
        .iter()
        .any(|i| i.node_id == acme_cache_id && matches!(i.origin, MatchOrigin::YamlRule { .. })));
    assert!(cls.items.iter().any(|i| i.node_id == my_log_app_id
        && matches!(i.origin, MatchOrigin::StructuralFingerprint { .. })));
    assert!(cls.items.iter().any(
        |i| i.node_id == old_ghost_id && matches!(i.origin, MatchOrigin::OrphanLeftover { .. })
    ));

    let index = SoftwareAttributionIndex::build(&inv);
    let attrs = index.attribute_tree(&tree, &env, &blacklist, Some(&cls));

    // Levels 1, 2, 3 must NOT appear in `attrs`.
    assert!(!attrs.contains_key(&acme_cache_id));
    assert!(!attrs.contains_key(&my_log_app_id));
    assert!(!attrs.contains_key(&old_ghost_id));

    // Level 5 protected paths must NOT appear in `attrs`.
    for blocked in [
        r"C:\Windows.old",
        r"C:\Windows.old\AcmeStudio",
        r"C:\Users\Alice\Dropbox",
        r"C:\Users\Alice\Dropbox\AcmeStudio",
        r"C:\Users\Alice\iCloudDrive\AcmeStudio",
        r"C:\Users\Alice\AppData\Local\Google\DriveFS",
        r"C:\Users\Alice\AppData\Local\Packages",
    ] {
        let id = tree.find_by_path(blocked).unwrap();
        assert!(
            !attrs.contains_key(&id),
            "protected path should not be attributed: {blocked}"
        );
    }

    // Spec 04 §5.3.2: `%LOCALAPPDATA%\Packages\<PackageFamilyName>` gets ExactPath attribution
    // while STILL remaining delete/junction-forbidden under `ProtectedBlacklist`.
    let contoso_path = r"C:\Users\Alice\AppData\Local\Packages\Contoso.NoteApp_8wekyb3d8bbwe";
    let contoso_id = tree.find_by_path(contoso_path).unwrap();
    assert_eq!(
        blacklist.check_delete_forbidden(contoso_path),
        Some(ProtectedPathKind::LocalAppDataPackages)
    );
    let contoso_attr = attrs
        .get(&contoso_id)
        .expect("installed Appx package dir should be attributed");
    assert_eq!(contoso_attr.confidence, AttributionConfidence::ExactPath);
    assert_eq!(contoso_attr.source_kind, SoftwareInstallKind::Appx);
    assert_eq!(contoso_attr.display_name, "Contoso NoteApp");

    // Level 6 hits succeed cleanly.
    let pf_acme_id = tree.find_by_path(r"C:\Program Files\AcmeStudio").unwrap();
    assert_eq!(
        attrs.get(&pf_acme_id).map(|a| a.confidence),
        Some(AttributionConfidence::ExactPath)
    );
    let roaming_acme_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\AcmeStudio")
        .unwrap();
    assert_eq!(
        attrs.get(&roaming_acme_id).map(|a| a.confidence),
        Some(AttributionConfidence::StrongName)
    );
    let docs_acme_id = tree
        .find_by_path(r"C:\Users\Alice\Documents\AcmeStudio")
        .unwrap();
    assert_eq!(
        attrs.get(&docs_acme_id).map(|a| a.confidence),
        Some(AttributionConfidence::StrongName)
    );
    let docs_generic_id = tree
        .find_by_path(r"C:\Users\Alice\Documents\My Games")
        .unwrap();
    assert!(!attrs.contains_key(&docs_generic_id));
}

#[test]
fn conflict_resolution_prefers_longest_prefix_non_system_and_install_dirs_and_ignores_installer_caches(
) {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");

    let mut sys_comp = uninstall(
        "CoreFooSys",
        UninstallSource::Hklm64,
        Some("CoreFoo"),
        Some("SomeCorp"),
        None,
    );
    sys_comp.is_system_component = true;

    let mut burn_uninstall = uninstall(
        "MyRealTool",
        UninstallSource::Hklm64,
        Some("MyRealTool"),
        Some("ToolVendor"),
        Some(r"C:\Program Files\OuterSuite\MyRealTool"),
    );
    burn_uninstall.uninstall_string = Some(
        r#""C:\ProgramData\Package Cache\{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\setup.exe" /uninstall"#
            .to_string(),
    );

    let outer_suite = uninstall(
        "OuterSuite",
        UninstallSource::Hklm64,
        Some("OuterSuite"),
        Some("ToolVendor"),
        Some(r"C:\Program Files\OuterSuite"),
    );

    let mut non_sys_with_dir = uninstall(
        "WidgetPro",
        UninstallSource::Hklm64,
        Some("WidgetPro"),
        Some("WidgetCo"),
        Some(r"C:\Program Files\WidgetPro"),
    );
    non_sys_with_dir.is_system_component = false;

    let inv = InstalledSoftwareInventory::from_entries(
        vec![sys_comp, burn_uninstall, outer_suite, non_sys_with_dir],
        vec![],
    );
    let index = SoftwareAttributionIndex::build(&inv);

    // Longer install_dir prefix wins for nested install `OuterSuite\MyRealTool`.
    let inner_hit = index
        .match_directory_path(r"C:\Program Files\OuterSuite\MyRealTool", &env)
        .unwrap();
    assert_eq!(inner_hit.display_name, "MyRealTool");
    assert_eq!(inner_hit.confidence, AttributionConfidence::ExactPath);

    let outer_hit = index
        .match_directory_path(r"C:\Program Files\OuterSuite", &env)
        .unwrap();
    assert_eq!(outer_hit.display_name, "OuterSuite");

    // WiX/Burn `ProgramData\Package Cache\{guid}` from UninstallString must NOT be indexed as install_dir!
    assert!(index
        .match_directory_path(
            r"C:\ProgramData\Package Cache\{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
            &env
        )
        .is_none());

    // System component fallback only matches when no non-system entity competes.
    assert!(index
        .match_directory_path(r"C:\Users\Alice\AppData\Local\CoreFoo", &env)
        .is_some());
}

#[test]
fn cjk_names_two_char_whitelist_and_serde_snake_case_contract() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let inv = InstalledSoftwareInventory::from_entries(
        vec![
            uninstall(
                "JianyingPro",
                UninstallSource::Hkcu,
                Some("剪映专业版"),
                Some("ByteDance"),
                Some(r"C:\Users\Alice\AppData\Local\JianyingPro"),
            ),
            uninstall(
                "AstralUv",
                UninstallSource::Hkcu,
                Some("uv"),
                Some("Astral"),
                None,
            ),
            uninstall(
                "ShortIo",
                UninstallSource::Hkcu,
                Some("io"),
                Some("RandomVendor"),
                None,
            ),
        ],
        vec![],
    );

    let index = SoftwareAttributionIndex::build(&inv);

    // CJK >= 2 chars matches cleanly
    let cjk = index
        .match_directory_path(r"C:\Users\Alice\Documents\剪映专业版", &env)
        .expect("CJK app name should match");
    assert_eq!(cjk.confidence, AttributionConfidence::StrongName);

    // 2-char whitelist `uv` matches, whereas non-whitelisted 2-char ASCII `io` is rejected
    let uv = index
        .match_directory_path(r"C:\Users\Alice\AppData\Local\uv", &env)
        .expect("uv 2-char whitelist should match");
    assert_eq!(uv.display_name, "uv");
    assert!(index
        .match_directory_path(r"C:\Users\Alice\AppData\Local\io", &env)
        .is_none());

    // Category inference keeps JianyingPro as Entertainment
    let jy_entity = index
        .entities()
        .iter()
        .find(|e| e.display_name == "剪映专业版")
        .unwrap();
    assert_eq!(jy_entity.inferred_category, RuleCategory::Entertainment);

    // JSON serialization strictly matches Spec 04 §5.2 snake_case contract
    let json = serde_json::to_value(&uv).unwrap();
    assert_eq!(json["source_kind"], "win32");
    assert_eq!(json["confidence"], "strong_name");
    let roundtrip: SoftwareAttribution = serde_json::from_value(json).unwrap();
    assert_eq!(roundtrip, uv);
}

#[test]
fn dev_database_and_reverse_engineering_tools_infer_dev_category() {
    let inv = InstalledSoftwareInventory::from_entries(
        vec![
            uninstall(
                "postgresql-18",
                UninstallSource::Hklm64,
                Some("PostgreSQL 18"),
                Some("PostgreSQL Global Development Group"),
                Some(r"C:\Program Files\PostgreSQL\18"),
            ),
            uninstall(
                "ida-pro-8-3",
                UninstallSource::Hklm64,
                Some("IDA Pro 8.3.230608"),
                Some("Hex-Rays SA"),
                Some(r"C:\Program Files\IDA Pro 8.3"),
            ),
        ],
        vec![],
    );

    let index = SoftwareAttributionIndex::build(&inv);
    for name in ["PostgreSQL 18", "IDA Pro 8.3.230608"] {
        let ent = index
            .entities()
            .iter()
            .find(|e| e.display_name == name)
            .expect("entity should be indexed");
        assert_eq!(
            ent.inferred_category,
            RuleCategory::Dev,
            "{name} should infer RuleCategory::Dev"
        );
    }
}
