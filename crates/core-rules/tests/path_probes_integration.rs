use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_rules::{
    load_rules_from_dir, probe_dynamic_paths_with_sources, probe_local_dynamic_paths,
    CompiledRuleEngine, DynamicPathHints, EnvContext, FingerprintConfig,
    InstalledSoftwareInventory, ProbeSources, RiskLevel, RuleCategory, RuleSource, UninstallEntry,
    UninstallSource, MAX_PROBE_FILE_BYTES,
};

fn builtin_rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
}

struct TempFixtureDir {
    root: PathBuf,
}

impl TempFixtureDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "diskpulse_path_probes_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&root).expect("create temp probe fixture dir");
        Self { root }
    }

    fn write_utf8(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, content.as_bytes()).expect("write utf8 fixture");
        path
    }

    fn write_utf16_le_bom(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        let mut bytes = vec![0xFFu8, 0xFEu8];
        for unit in content.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, &bytes).expect("write utf16 fixture");
        path
    }
}

impl Drop for TempFixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn probes_compile_custom_steam_wechat_and_qq_paths_into_rule_engine() {
    let fx = TempFixtureDir::new("e2e_valid");
    let vdf_path = fx.write_utf8(
        "Steam/steamapps/libraryfolders.vdf",
        r#"
"libraryfolders"
{
	"0"
	{
		"path"		"C:\\Program Files (x86)\\Steam"
	}
	"1"
	{
		"path"		"D:\\SteamLibrary"
	}
	"2"
	{
		"path"		"E:\\游戏库\\Steam"
	}
}
"#,
    );
    let wechat_ini = fx.write_utf8("WeChat/3ebffe94.ini", "D:\\IMData\\WeChatRoot\0");
    let qq_ini = fx.write_utf16_le_bom(
        "QQ/UserDataInfo.ini",
        "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=E:\\IMData\\Tencent Files\r\n",
    );

    let env = EnvContext::from_user_profile(r"C:\Users\张三");
    let sources = ProbeSources {
        steam_vdf_paths: vec![vdf_path],
        wechat_ini_path: Some(wechat_ini),
        wechat_v3_registry_path: None,
        wechat_v4_registry_path: Some(r"F:\WeChat4".to_string()),
        qq_ini_path: Some(qq_ini),
    };

    let hints = probe_dynamic_paths_with_sources(&env, &sources);
    assert!(
        hints.warnings.is_empty(),
        "valid fixtures should not produce warnings, got: {:?}",
        hints.warnings
    );

    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let engine = CompiledRuleEngine::compile_with_dynamic_paths(
        rule_set,
        env,
        FingerprintConfig::default(),
        &hints,
    )
    .expect("compile builtin rules with dynamic paths");

    assert!(
        engine.diagnostics().dynamic_pattern_count >= 9,
        "expected dynamic patterns for Steam(2 new) + WeChat 3.x(4) + WeChat 4.0(2) + QQ(2), got {}",
        engine.diagnostics().dynamic_pattern_count
    );
    assert!(
        engine.diagnostics().probe_warnings.is_empty(),
        "unexpected probe warnings: {:?}",
        engine.diagnostics().probe_warnings
    );

    let cases = [
        (
            r"D:\SteamLibrary\steamapps",
            "ent-steam-library",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"E:\游戏库\Steam\steamapps",
            "ent-steam-library",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"D:\IMData\WeChatRoot\WeChat Files",
            "im-wechat-files",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"D:\IMData\WeChatRoot\WeChat Files\wxid_abc\FileStorage\Cache",
            "im-wechat-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"D:\IMData\WeChatRoot\WeChat Files\wxid_abc\FileStorage\Temp",
            "im-wechat-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"F:\WeChat4\xwechat_files",
            "im-wechat-files",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"F:\WeChat4\xwechat_files\wxid_v4\cache",
            "im-wechat-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"E:\IMData\Tencent Files",
            "im-qq-data",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"E:\IMData\Tencent Files\10001\nt_qq\nt_data\Pic\2026-12\Thumb",
            "im-qq-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
    ];

    for (path, expected_id, expected_risk, expected_cat) in cases {
        let hit = engine
            .match_path(path)
            .unwrap_or_else(|| panic!("expected dynamic path '{path}' to match '{expected_id}'"));
        assert_eq!(hit.rule_id, expected_id, "wrong rule for '{path}'");
        assert_eq!(hit.risk_level, expected_risk, "wrong risk for '{path}'");
        assert_eq!(hit.category, expected_cat, "wrong category for '{path}'");
    }

    // Chat DBs and received documents inside custom WeChat / QQ paths must NEVER match Safe rules.
    for sensitive in [
        r"D:\IMData\WeChatRoot\WeChat Files\wxid_abc\Msg\MSG0.db",
        r"D:\IMData\WeChatRoot\WeChat Files\wxid_abc\FileStorage\File\2026-12\合同.pdf",
        r"E:\IMData\Tencent Files\10001\Image\Group2\orig.jpg",
    ] {
        if let Some(hit) = engine.match_path(sensitive) {
            assert_ne!(
                hit.risk_level,
                RiskLevel::Safe,
                "sensitive file '{sensitive}' under dynamic root must NEVER match Safe rule '{}'",
                hit.rule_id
            );
        }
    }
}

#[test]
fn probes_reject_oversized_files_and_unsafe_blacklisted_or_container_paths_without_blocking() {
    let fx = TempFixtureDir::new("safety");

    // 1. Oversized VDF (> 1 MiB) must be skipped with a warning (bounded read).
    let oversized_vdf = fx.root.join("oversized_libraryfolders.vdf");
    let big_payload = vec![b' '; (MAX_PROBE_FILE_BYTES as usize) + 128];
    fs::write(&oversized_vdf, &big_payload).expect("write oversized vdf");

    // 2. VDF containing protected OS & cloud sync paths must be filtered out with warnings.
    let hostile_vdf = fx.write_utf8(
        "hostile_libraryfolders.vdf",
        r#"
"libraryfolders"
{
    "0" { "path" "C:\\Windows" }
    "1" { "path" "C:\\Users\\DevAlice\\OneDrive" }
    "2" { "path" "C:\\Users\\DevAlice\\Dropbox" }
    "3" { "path" "D:\\ValidGames" }
}
"#,
    );

    // 3. WeChat INI pointing at C:\Windows\System32 and QQ INI pointing at Documents container root.
    let hostile_wechat = fx.write_utf8("wechat_bad.ini", r"C:\Windows\System32");
    let hostile_qq = fx.write_utf8(
        "qq_bad.ini",
        "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=C:\\Users\\DevAlice\\Documents\r\n",
    );

    let env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    let sources = ProbeSources {
        steam_vdf_paths: vec![oversized_vdf, hostile_vdf],
        wechat_ini_path: Some(hostile_wechat),
        wechat_v3_registry_path: Some(r"C:\Users\DevAlice\OneDrive".to_string()),
        wechat_v4_registry_path: Some(r"C:\Users\DevAlice\Dropbox".to_string()),
        qq_ini_path: Some(hostile_qq),
    };

    let hints = probe_dynamic_paths_with_sources(&env, &sources);
    assert!(
        hints.warnings.len() >= 6,
        "expected warnings for oversized VDF + 3 hostile Steam paths + hostile WeChat/QQ paths, got: {:?}",
        hints.warnings
    );
    assert_eq!(hints.bindings.len(), 1);
    assert_eq!(hints.bindings[0].rule_id, "ent-steam-library");
    assert_eq!(hints.bindings[0].path_template, r"D:\ValidGames\steamapps");

    // 4. Even if a caller directly injects malicious/non-compliant bindings into DynamicPathHints,
    //    CompiledRuleEngine::compile_with_dynamic_paths must reject them with warnings and NOT fail.
    let mut manual_hostile = DynamicPathHints::new();
    manual_hostile.add_binding("im-wechat-cache", r"C:\Windows\System32", "manual_test");
    manual_hostile.add_binding("im-qq-data", r"C:\Users\DevAlice\Documents", "manual_test");
    manual_hostile.add_binding(
        "ent-steam-library",
        r"\\evil\share\steamapps",
        "manual_test",
    );
    manual_hostile.add_binding("nonexistent-rule-id", r"D:\Other\Data", "manual_test");
    manual_hostile.add_steam_library(r"G:\SafeSteam\steamapps", "manual_test");

    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let engine = CompiledRuleEngine::compile_with_dynamic_paths(
        rule_set,
        env,
        FingerprintConfig::default(),
        &manual_hostile,
    )
    .expect("hostile dynamic bindings must be warned & skipped, never abort compile");

    assert_eq!(engine.diagnostics().dynamic_pattern_count, 1);
    assert!(engine.diagnostics().probe_warnings.len() >= 4);
    assert_eq!(
        engine
            .match_path(r"G:\SafeSteam\steamapps")
            .expect("safe binding still compiles")
            .rule_id,
        "ent-steam-library"
    );
    assert_eq!(
        engine
            .match_path(r"C:\Windows\System32")
            .expect("System32 remains Forbidden")
            .risk_level,
        RiskLevel::Forbidden
    );
    assert!(engine.match_path(r"C:\Users\DevAlice\Documents").is_none());
}

#[test]
fn probe_local_dynamic_paths_discovers_steam_from_inventory_install_location() {
    let fx = TempFixtureDir::new("inventory_steam");
    let custom_steam_dir = fx.root.join("CustomSteamInstall");
    let vdf_rel = "CustomSteamInstall/steamapps/libraryfolders.vdf";
    fx.write_utf8(
        vdf_rel,
        r#"
"libraryfolders"
{
    "0" { "path" "H:\\NVMeGames" }
}
"#,
    );

    let inv = InstalledSoftwareInventory::from_entries(
        vec![UninstallEntry {
            registry_key: "Steam".to_string(),
            source: UninstallSource::Hklm32,
            display_name: Some("Steam".to_string()),
            publisher: Some("Valve Corporation".to_string()),
            install_location: Some(custom_steam_dir.to_string_lossy().into_owned()),
            uninstall_string: None,
            display_icon: None,
            is_system_component: false,
        }],
        vec![],
    );

    // Point standard profile/programfiles to empty temp subdirs so only the inventory Steam VDF fires.
    let fake_profile = fx.root.join("EmptyUser");
    let fake_pf86 = fx.root.join("EmptyPF86");
    let fake_pf = fx.root.join("EmptyPF");
    let fake_public = fx.root.join("EmptyPublic");
    let env = EnvContext::from_user_profile(fake_profile.to_string_lossy())
        .with_var("PROGRAMFILES(X86)", fake_pf86.to_string_lossy())
        .with_var("PROGRAMFILES", fake_pf.to_string_lossy())
        .with_var("PUBLIC", fake_public.to_string_lossy());

    let hints = probe_local_dynamic_paths(&env, Some(&inv), Some("S-1-5-21-0-0-0-999999"));
    assert!(
        hints
            .bindings
            .iter()
            .any(|b| b.rule_id == "ent-steam-library"
                && b.path_template == r"H:\NVMeGames\steamapps"),
        "expected Steam library from inventory InstallLocation, got: {:?}",
        hints.bindings
    );
}
