//! Integration tests for declarative user YAML playbooks (`core_rules::playbook`).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use core_rules::{
    delete_playbook_from_dir, export_playbook_yaml_redacted, import_playbook_yaml,
    load_playbook_by_id, parse_and_validate_playbook_yaml, save_playbook_to_dir,
    scan_playbooks_dir, EnvContext, PlaybookRecipeKind, UserPlaybookDefinition, UserPlaybookStep,
    ALL_PLAYBOOK_RECIPES, MAX_PLAYBOOK_FILE_BYTES, MAX_PLAYBOOK_STEPS, PLAYBOOK_SCHEMA_VERSION,
};

fn non_c_profile_env() -> EnvContext {
    let mut env = EnvContext::new();
    env.set("USERPROFILE", r"D:\Profiles\John Doe");
    env.set("LOCALAPPDATA", r"D:\Profiles\John Doe\AppData\Local");
    env.set("APPDATA", r"D:\Profiles\John Doe\AppData\Roaming");
    env
}

fn sandbox_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "diskpulse_playbook_{label}_{}_{}",
        std::process::id(),
        ts
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn playbook_schema_limits_duplicate_ids_yml_migration_and_policy_guardrails() {
    assert_eq!(PLAYBOOK_SCHEMA_VERSION, 1);
    assert_eq!(MAX_PLAYBOOK_FILE_BYTES, 256 * 1024);
    assert_eq!(MAX_PLAYBOOK_STEPS, 16);
    assert_eq!(ALL_PLAYBOOK_RECIPES.len(), 8);

    let bad_cases = [
        ("schema_version: 2\nid: v2\nname: V2\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n", "playbook_schema_invalid"),
        ("schema_version: 1\nid: empty\nname: Empty\nsteps: []\n", "playbook_schema_invalid"),
        ("schema_version: 1\nid: dup-step\nname: Dup\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n  - step_id: s1\n    recipe_kind: duplicate_quarantine\n", "playbook_schema_invalid"),
        ("schema_version: 1\nid: bad-dup-policy\nname: No Hardlink\nsteps:\n  - step_id: s1\n    recipe_kind: duplicate_quarantine\n    params:\n      retention_policy: hardlink_merge\n", "playbook_invalid_param"),
        ("schema_version: 1\nid: bad-subpath\nname: Traversal\nsteps:\n  - step_id: s1\n    recipe_kind: duplicate_quarantine\n    params:\n      scope_subpath: \"..\\\\Windows\"\n", "playbook_invalid_param"),
        ("schema_version: 1\nid: low-dormant\nname: Low Days\nsteps:\n  - step_id: s1\n    recipe_kind: dormant_project_artifacts\n    params:\n      min_dormant_days: 1\n", "playbook_invalid_param"),
        ("schema_version: 1\nid: bad-wof\nname: Bad WOF\nsteps:\n  - step_id: s1\n    recipe_kind: wof_in_place_compress\n    params:\n      min_saving_ratio: 1.5\n", "playbook_invalid_param"),
    ];

    for (yaml, expected_code) in bad_cases {
        let err = parse_and_validate_playbook_yaml(yaml).unwrap_err();
        assert_eq!(
            err.code(),
            expected_code,
            "yaml should fail with {expected_code}: {yaml}"
        );
    }

    let dir = sandbox_dir("dup-and-yml");
    let def = UserPlaybookDefinition {
        schema_version: 1,
        id: "dev-clean".to_string(),
        name: "开发缓存常规维护".to_string(),
        description: r"针对 D:\Profiles\John Doe 的开发环境".to_string(),
        target_volume: Some("c:".to_string()),
        steps: vec![UserPlaybookStep {
            step_id: "step-1".to_string(),
            recipe_kind: PlaybookRecipeKind::SoftwareSafeCache,
            enabled_by_default: true,
            params: serde_json::Map::new(),
        }],
    };

    let yaml_text = export_playbook_yaml_redacted(&def, &non_c_profile_env()).unwrap();
    assert!(!yaml_text.contains("John Doe"));
    assert!(yaml_text.contains("%USERPROFILE%"));

    fs::write(dir.join("dev-clean.yml"), &yaml_text).unwrap();
    fs::write(dir.join("zzz-duplicate.yaml"), &yaml_text).unwrap();

    let scan = scan_playbooks_dir(&dir).unwrap();
    assert_eq!(scan.playbooks.len(), 1);
    assert_eq!(scan.parse_warnings.len(), 1);
    assert_eq!(scan.parse_warnings[0].file_name, "zzz-duplicate.yaml");

    fs::remove_file(dir.join("zzz-duplicate.yaml")).unwrap();
    let saved = save_playbook_to_dir(&dir, &def).unwrap();
    assert_eq!(saved.file_name, "dev-clean.yaml");
    assert_eq!(saved.target_volume.as_deref(), Some("C:"));
    assert!(!dir.join("dev-clean.yml").exists());

    let loaded = load_playbook_by_id(&dir, "dev-clean").unwrap();
    assert_eq!(loaded.definition.target_volume.as_deref(), Some("C:"));

    let del = delete_playbook_from_dir(&dir, "dev-clean").unwrap();
    assert_eq!(del.deleted_id, "dev-clean");

    let imported = import_playbook_yaml(&dir, &yaml_text, false).unwrap();
    assert_eq!(imported.id, "dev-clean");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn playbook_rejects_junction_reparse_playbooks_directory() {
    use std::process::Command;

    let root = sandbox_dir("junction-guard");
    let real_outside = root.join("outside");
    let junction_pb = root.join("playbooks_link");
    fs::create_dir_all(&real_outside).unwrap();

    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_pb.to_string_lossy(),
            &real_outside.to_string_lossy(),
        ])
        .status();

    if let Ok(st) = status {
        if st.success() {
            let err = scan_playbooks_dir(&junction_pb).unwrap_err();
            assert_eq!(err.code(), "playbook_guard_blocked");

            let valid = UserPlaybookDefinition {
                schema_version: 1,
                id: "safe-id".to_string(),
                name: "Safe".to_string(),
                description: String::new(),
                target_volume: None,
                steps: vec![UserPlaybookStep {
                    step_id: "s1".to_string(),
                    recipe_kind: PlaybookRecipeKind::SoftwareSafeCache,
                    enabled_by_default: true,
                    params: serde_json::Map::new(),
                }],
            };
            let save_err = save_playbook_to_dir(&junction_pb, &valid).unwrap_err();
            assert_eq!(save_err.code(), "playbook_guard_blocked");

            let _ = fs::remove_dir(&junction_pb);
        }
    }

    let _ = fs::remove_dir_all(&root);
}
