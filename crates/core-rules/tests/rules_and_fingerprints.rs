use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use core_mft::{
    build_tree_from_mft, walk_directory_tree, DataStream, DirectoryTree, FileNameAttr,
    FileNameNamespace, FileReference, MftRecord, WalkOptions, FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
};
use core_rules::{
    detect_fingerprint_for_node, load_rules_from_dir, load_rules_with_user_overrides,
    parse_rules_yaml, CompiledRuleEngine, EnvContext, FingerprintConfig, FingerprintKind,
    MatchOrigin, ProtectedBlacklist, ProtectedPathKind, RiskLevel, RuleAction, RuleCategory,
    RuleError, RuleSet, RuleSource,
};

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn new(label: &str) -> Self {
        let id = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diskpulse_core_rules_{label}_{}_{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&root).expect("create temp sandbox");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write_file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, bytes).expect("write test file");
        path
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Helper for constructing realistic multi-GB / multi-MB synthetic NTFS `DirectoryTree` fixtures
/// in memory without touching the real filesystem.
struct SyntheticTreeBuilder {
    next_frn: u64,
    records: Vec<MftRecord>,
}

impl SyntheticTreeBuilder {
    fn new() -> Self {
        Self {
            next_frn: 100,
            records: Vec::new(),
        }
    }

    fn add_dir(&mut self, parent_frn: u64, name: &str) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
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

    fn add_reparse_dir(&mut self, parent_frn: u64, name: &str, reparse_tag: u32) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY | 0x0400,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: Some(reparse_tag),
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: FILE_ATTR_DIRECTORY | 0x0400,
                reparse_value: reparse_tag,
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

    fn add_file(&mut self, parent_frn: u64, name: &str, allocated_bytes: u64) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        self.records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: 0,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: allocated_bytes,
                real_size: allocated_bytes,
                flags: 0,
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

const SPEC_UV_RULE_YAML: &str = r#"
id: ai-uv-cache
name: Python uv / uvx 包缓存
category: ai_dev
risk_level: safe
match:
  paths:
    - "%LOCALAPPDATA%\\uv\\cache"
    - "%USERPROFILE%\\.cache\\uv"
explain:
  summary: "AI 编程与 MCP 工具通过 uv/uvx 下载的 Python wheel 缓存，长期只增不减。"
  impact: "清空不影响已有虚拟环境，仅在下次安装新依赖时重新下载。"
actions:
  - type: command
    label: "使用官方命令精准裁剪旧缓存"
    template_id: "uv_cache_prune"
  - type: env_redirect
    label: "配置 UV_CACHE_DIR 引流至其他盘"
    env_var: "UV_CACHE_DIR"
    default_subdir: "DevCache\\uv"
"#;

#[test]
fn parses_spec_02_uv_rule_verbatim_and_matches_expanded_paths() {
    let loaded =
        parse_rules_yaml(SPEC_UV_RULE_YAML, RuleSource::Builtin, None).expect("parse spec uv rule");
    assert_eq!(loaded.len(), 1);

    let rule = &loaded[0].definition;
    assert_eq!(rule.id, "ai-uv-cache");
    // SPEC_UV_RULE_YAML uses legacy V1.0 `category: ai_dev`, which must alias to `RuleCategory::Dev`.
    assert_eq!(rule.category, RuleCategory::Dev);
    assert_eq!(rule.risk_level, RiskLevel::Safe);
    assert_eq!(rule.match_spec.paths.len(), 2);
    assert_eq!(rule.actions.len(), 2);

    let rule_set = RuleSet::from_loaded(loaded).expect("build rule set");
    let env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set, env).expect("compile engine");

    let hit1 = engine
        .match_path(r"C:\Users\DevAlice\AppData\Local\uv\cache")
        .expect("match localappdata uv cache");
    assert_eq!(hit1.rule_id, "ai-uv-cache");
    assert_eq!(hit1.risk_level, RiskLevel::Safe);
    assert_eq!(hit1.source, RuleSource::Builtin);

    let hit2 = engine
        .match_path("c:/users/devalice/.cache/uv/")
        .expect("match dot-cache uv case-insensitively");
    assert_eq!(hit2.rule_id, "ai-uv-cache");

    // Different user profile must NOT match.
    assert!(engine
        .match_path(r"C:\Users\Administrator\AppData\Local\uv\cache")
        .is_none());
}

#[test]
fn loads_directory_with_single_sequence_wrapper_and_user_overrides() {
    let sandbox = TempSandbox::new("dir_loader");
    let builtin_dir = sandbox.path().join("builtin");
    let user_dir = sandbox.path().join("user");

    // 1. Single rule mapping
    sandbox.write_file(r"builtin\01_uv.yaml", SPEC_UV_RULE_YAML.as_bytes());

    // 2. Sequence of rules in a nested directory (.yml extension)
    let seq_yaml = r#"
- id: dev-npm-cache
  name: npm 缓存
  category: ai_dev
  risk_level: safe
  match:
    paths:
      - "%LOCALAPPDATA%\\npm-cache"
  explain:
    summary: "npm 下载包缓存。"
    impact: "清空后下次安装重新下载。"
  actions:
    - type: quarantine
      label: "移入隔离区"
- id: win-temp
  name: Windows 临时目录
  category: system
  risk_level: safe
  match:
    paths:
      - "%WINDIR%\\Temp"
  explain:
    summary: "系统级临时文件目录。"
    impact: "未占用的旧临时文件可移入隔离区。"
  actions:
    - type: quarantine
      label: "移入隔离区"
"#;
    sandbox.write_file(r"builtin\nested\02_seq.yml", seq_yaml.as_bytes());

    // 3. `{ rules: [...] }` wrapper + non-YAML file ignored
    let wrapper_yaml = r#"
rules:
  - id: im-wechat-cache
    name: 微信本地缓存
    category: im
    risk_level: safe
    match:
      paths:
        - "%USERPROFILE%\\Documents\\WeChat Files\\*\\FileStorage\\Cache"
    explain:
      summary: "微信图片与缩略图缓存。"
      impact: "清理不影响聊天记录文本。"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#;
    sandbox.write_file(r"builtin\03_im.yaml", wrapper_yaml.as_bytes());
    sandbox.write_file(r"builtin\README.md", b"ignored markdown file");

    // User override for `dev-npm-cache` + brand-new custom rule
    let user_yaml = r#"
rules:
  - id: dev-npm-cache
    name: npm 缓存（个人覆盖）
    category: ai_dev
    risk_level: command
    match:
      paths:
        - "%LOCALAPPDATA%\\npm-cache"
    explain:
      summary: "自定义优先使用官方命令清理。"
      impact: "更稳妥。"
    actions:
      - type: command
        label: "执行 npm cache clean"
        template_id: "npm_cache_clean"
  - id: user-custom-models
    name: 个人自定义模型库
    category: ai_dev
    risk_level: migrate
    match:
      paths:
        - "%CUSTOM_MODEL_DIR%"
        - "%USERPROFILE%\\MyModels"
    explain:
      summary: "本地自建权重库。"
      impact: "建议无损搬家至 D 盘。"
    actions:
      - type: migrate
        label: "无损搬家"
        default_subdir: "AIModels\\Custom"
"#;
    sandbox.write_file(r"user\personal.yaml", user_yaml.as_bytes());

    let loaded = load_rules_with_user_overrides(&builtin_dir, Some(&user_dir))
        .expect("load builtin + user overrides");
    assert_eq!(loaded.len(), 5);

    let npm = loaded.get("dev-npm-cache").expect("npm rule present");
    assert_eq!(npm.source, RuleSource::User);
    assert_eq!(npm.definition.risk_level, RiskLevel::Command);

    let env = EnvContext::from_user_profile(r"C:\Users\张三");
    let engine = CompiledRuleEngine::compile(loaded, env).expect("compile merged rules");

    // `%CUSTOM_MODEL_DIR%` was unset -> recorded in unresolved diagnostics while `%USERPROFILE%\MyModels` works!
    assert_eq!(engine.diagnostics().unresolved_patterns.len(), 1);
    assert_eq!(
        engine.diagnostics().unresolved_patterns[0].missing_vars,
        vec!["CUSTOM_MODEL_DIR".to_string()]
    );
    assert!(engine.match_path(r"C:\Users\张三\MyModels").is_some());

    // Wildcard Chinese path match for WeChat cache
    let wechat = engine
        .match_path(r"C:\Users\张三\Documents\WeChat Files\wxid_测试888\FileStorage\Cache")
        .expect("match wechat wildcard");
    assert_eq!(wechat.rule_id, "im-wechat-cache");
}

#[test]
fn rejects_duplicate_ids_unknown_fields_and_shell_injection() {
    // 1. Duplicate rule IDs across files in same directory
    let sandbox = TempSandbox::new("dup_ids");
    sandbox.write_file("a.yaml", SPEC_UV_RULE_YAML.as_bytes());
    sandbox.write_file("b.yaml", SPEC_UV_RULE_YAML.as_bytes());
    let dup_err = load_rules_from_dir(sandbox.path(), RuleSource::Builtin).unwrap_err();
    assert!(
        matches!(dup_err, RuleError::DuplicateRuleId { rule_id, .. } if rule_id == "ai-uv-cache")
    );

    // 2. Arbitrary shell field rejected by `deny_unknown_fields`
    let shell_yaml = r#"
id: bad-shell
name: 非法 Shell 规则
category: ai_dev
risk_level: command
match:
  paths:
    - "%LOCALAPPDATA%\\foo"
explain:
  summary: "bad"
  impact: "bad"
actions:
  - type: command
    label: "run shell"
    shell: "cmd.exe /c rd /s /q C:\\"
"#;
    let err = parse_rules_yaml(shell_yaml, RuleSource::User, None).unwrap_err();
    assert!(matches!(err, RuleError::YamlParse { .. }));

    // 3. Shell metacharacters in template_id rejected by validator
    let bad_template_yaml = r#"
id: bad-template-id
name: 非法模板 ID
category: ai_dev
risk_level: command
match:
  paths:
    - "%LOCALAPPDATA%\\foo"
explain:
  summary: "bad"
  impact: "bad"
actions:
  - type: command
    label: "inject"
    template_id: "uv_prune && calc"
"#;
    let err = parse_rules_yaml(bad_template_yaml, RuleSource::User, None).unwrap_err();
    assert!(matches!(err, RuleError::Validation { .. }));

    // 4. Path traversal in `env_redirect.default_subdir` rejected
    let traversal_yaml = r#"
id: bad-subdir
name: 非法路径穿越
category: ai_dev
risk_level: migrate
match:
  paths:
    - "%LOCALAPPDATA%\\foo"
explain:
  summary: "bad"
  impact: "bad"
actions:
  - type: env_redirect
    label: "redirect"
    env_var: "FOO_DIR"
    default_subdir: "..\\Windows\\System32"
"#;
    let err = parse_rules_yaml(traversal_yaml, RuleSource::User, None).unwrap_err();
    assert!(matches!(err, RuleError::Validation { .. }));

    // 5. Forbidden rule with quarantine action rejected
    let bad_forbidden = r#"
id: bad-forbidden
name: 禁删规则带隔离动作
category: system
risk_level: forbidden
match:
  paths:
    - "%WINDIR%\\WinSxS"
explain:
  summary: "forbidden"
  impact: "broken"
actions:
  - type: quarantine
    label: "不应允许"
"#;
    let err = parse_rules_yaml(bad_forbidden, RuleSource::Builtin, None).unwrap_err();
    assert!(matches!(err, RuleError::Validation { .. }));
}

#[test]
fn enforces_hardcoded_protected_blacklist_for_quarantine_and_junction() {
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");

    let cases: &[(&str, &str, &str, ProtectedPathKind)] = &[
        (
            "del-system32",
            r"%WINDIR%\System32\drivers",
            "quarantine",
            ProtectedPathKind::System32,
        ),
        (
            "del-winsxs",
            r"%WINDIR%\WinSxS",
            "quarantine",
            ProtectedPathKind::WinSxS,
        ),
        (
            "del-windowsapps",
            r"%PROGRAMFILES%\WindowsApps",
            "quarantine",
            ProtectedPathKind::WindowsApps,
        ),
        (
            "del-packages",
            r"%LOCALAPPDATA%\Packages\SomeApp",
            "quarantine",
            ProtectedPathKind::LocalAppDataPackages,
        ),
        (
            "del-vss",
            r"C:\System Volume Information",
            "quarantine",
            ProtectedPathKind::SystemVolumeInformation,
        ),
        (
            "del-recycle",
            r"C:\$Recycle.Bin",
            "quarantine",
            ProtectedPathKind::RecycleBin,
        ),
        (
            "del-onedrive",
            r"%USERPROFILE%\OneDrive\Work",
            "quarantine",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            "del-wildcard-root",
            r"C:\*",
            "quarantine",
            ProtectedPathKind::WindowsRoot,
        ),
        (
            "junction-windows-temp",
            r"%WINDIR%\Temp",
            "migrate",
            ProtectedPathKind::WindowsRoot,
        ),
        (
            "junction-wsl-docker",
            r"%LOCALAPPDATA%\Docker\wsl\disk",
            "migrate",
            ProtectedPathKind::WslDirectory,
        ),
        (
            "junction-packages-glob",
            r"%LOCALAPPDATA%\Packages\*\LocalState",
            "migrate",
            ProtectedPathKind::LocalAppDataPackages,
        ),
    ];

    for &(id, path_tpl, action_type, expected_kind) in cases {
        let yaml = format!(
            r#"
id: {id}
name: 黑名单越权测试
category: system
risk_level: safe
match:
  paths:
    - "{}"
explain:
  summary: "test"
  impact: "test"
actions:
  - type: {action_type}
    label: "attempt"
"#,
            path_tpl.replace('\\', "\\\\")
        );
        let rules = parse_rules_yaml(&yaml, RuleSource::User, None).expect("parse rule");
        let set = RuleSet::from_loaded(rules).expect("ruleset");
        let err = CompiledRuleEngine::compile(set, env.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                RuleError::BlacklistViolation {
                    protected_kind,
                    ..
                } if protected_kind == expected_kind
            ),
            "expected BlacklistViolation({expected_kind:?}) for {id}, got: {err:?}"
        );
    }

    // Conversely, legitimate non-destructive command / native_move rules on WinSxS, System32,
    // and WSL `.vhdx` MUST compile cleanly.
    let safe_system_rules = r#"
rules:
  - id: win-winsxs
    name: Windows WinSxS 组件存储
    category: system
    risk_level: forbidden
    match:
      paths:
        - "%WINDIR%\\WinSxS"
    explain:
      summary: "系统核心组件存储，严禁直接删除。"
      impact: "仅可通过官方 DISM 命令安全瘦身。"
    actions:
      - type: command
        label: "使用 DISM 清理过期组件"
        template_id: "dism_start_component_cleanup"
  - id: win-system32
    name: Windows System32 核心目录
    category: system
    risk_level: forbidden
    match:
      paths:
        - "%WINDIR%\\System32"
    explain:
      summary: "操作系统内核与系统 DLL。"
      impact: "不可删除或迁移。"
    actions: []
  - id: wsl-vhdx
    name: WSL2 虚拟磁盘 ext4.vhdx
    category: ai_dev
    risk_level: command
    match:
      paths:
        - "%LOCALAPPDATA%\\Packages\\*\\LocalState\\ext4.vhdx"
        - "%LOCALAPPDATA%\\Docker\\wsl\\disk\\docker_data.vhdx"
    explain:
      summary: "WSL2 稀疏虚拟磁盘，删除内部文件后不会自动回收宿主机空间。"
      impact: "通过 virtdisk.dll 压缩或 wsl --manage --move 迁移。"
    actions:
      - type: command
        label: "无损压缩稀疏空洞"
        template_id: "compact_vhdx"
      - type: native_move
        label: "使用 wsl --manage --move 原生迁移"
        template_id: "wsl_manage_move"
"#;
    let rules = parse_rules_yaml(safe_system_rules, RuleSource::Builtin, None).unwrap();
    let set = RuleSet::from_loaded(rules).unwrap();
    let engine = CompiledRuleEngine::compile(set, env).expect("safe system rules must compile");
    assert_eq!(
        engine.match_path(r"C:\Windows\WinSxS").unwrap().risk_level,
        RiskLevel::Forbidden
    );
    assert_eq!(
        engine
            .match_path(r"C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu\LocalState\ext4.vhdx")
            .unwrap()
            .rule_id,
        "wsl-vhdx"
    );
}

#[test]
fn fingerprint_chromium_electron_cache_strictly_avoids_settings_and_credentials() {
    let sandbox = TempSandbox::new("chromium_fp");

    // 1. Typical Electron app containing User/settings.json + credential DBs + cache siblings
    let app = r"Users\Alice\AppData\Roaming\MysteryAgent";
    sandbox.write_file(
        &format!(r"{app}\User\settings.json"),
        br#"{"theme":"dark"}"#,
    );
    sandbox.write_file(&format!(r"{app}\Cookies"), b"sqlite-cookies");
    sandbox.write_file(&format!(r"{app}\Login Data"), b"sqlite-creds");
    sandbox.write_file(&format!(r"{app}\Local State"), b"{}");
    sandbox.write_file(&format!(r"{app}\Cache\Cache_Data\data_0"), &[1u8; 4096]);
    sandbox.write_file(&format!(r"{app}\Code Cache\js\entry.bin"), &[2u8; 4096]);
    sandbox.write_file(&format!(r"{app}\GPUCache\data_1"), &[3u8; 4096]);
    sandbox.write_file(&format!(r"{app}\DawnCache\shader.bin"), &[4u8; 4096]);

    // 2. Electron app with custom non-cache database (not in sensitive name list) + caches
    let custom_app = r"Users\Alice\AppData\Roaming\CustomElectronTool";
    sandbox.write_file(&format!(r"{custom_app}\my_notes.db"), &[9u8; 4096]);
    sandbox.write_file(&format!(r"{custom_app}\GPUCache\g0"), &[3u8; 2048]);
    sandbox.write_file(&format!(r"{custom_app}\Code Cache\c0"), &[2u8; 2048]);

    // 3. Pure cache container holding ONLY Chromium cache directories (no sensitive or user files)
    let pure_cache = r"Users\Alice\AppData\Local\PureWebCache";
    sandbox.write_file(&format!(r"{pure_cache}\Cache_Data\d0"), &[1u8; 2048]);
    sandbox.write_file(&format!(r"{pure_cache}\GPUCache\g0"), &[2u8; 2048]);
    sandbox.write_file(&format!(r"{pure_cache}\DawnCache\w0"), &[3u8; 2048]);

    // 4. Standalone GPUCache with NO sibling Chromium markers -> must NOT false-trigger
    sandbox.write_file(
        r"Users\Alice\AppData\Local\LoneTool\GPUCache\g0",
        &[7u8; 2048],
    );

    let tree = walk_directory_tree(sandbox.path(), "C:", &WalkOptions::default())
        .expect("walk chromium sandbox");
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let bl = ProtectedBlacklist::from_env(&env);
    let engine = CompiledRuleEngine::compile(RuleSet::new(), env).expect("compile empty engine");

    // Parent Electron root MUST NOT be classified as Safe (protects User/settings.json & Cookies!)
    let mystery_root = tree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\MysteryAgent")
        .unwrap();
    assert!(
        engine.classify_node(&tree, mystery_root).is_none(),
        "Electron root containing User/settings.json & Cookies must never match Safe fingerprint"
    );

    // User/settings.json folder MUST NOT match
    let user_dir = tree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\MysteryAgent\User")
        .unwrap();
    assert!(engine.classify_node(&tree, user_dir).is_none());

    // Individual sibling cache dirs MUST match 🟢 Safe
    for cache_sub in [
        "Cache",
        r"Cache\Cache_Data",
        "Code Cache",
        "GPUCache",
        "DawnCache",
    ] {
        let path = format!(r"C:\Users\Alice\AppData\Roaming\MysteryAgent\{cache_sub}");
        let nid = tree.find_by_path(&path).unwrap();
        let fp = detect_fingerprint_for_node(&tree, nid, &bl, &FingerprintConfig::default())
            .unwrap_or_else(|| panic!("expected Chromium fingerprint for {path}"));
        assert_eq!(fp.kind, FingerprintKind::ChromiumElectronCache);
        assert_eq!(fp.risk_level, RiskLevel::Safe);
        assert!(fp
            .actions
            .iter()
            .any(|a| matches!(a, RuleAction::Quarantine { .. })));
    }

    // CustomElectronTool root (contains `my_notes.db`) MUST NOT bulk-match Safe,
    // while its `GPUCache` and `Code Cache` match individually.
    let custom_root = tree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\CustomElectronTool")
        .unwrap();
    assert!(engine.classify_node(&tree, custom_root).is_none());
    let custom_gpu = tree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\CustomElectronTool\GPUCache")
        .unwrap();
    assert_eq!(
        engine.classify_node(&tree, custom_gpu).unwrap().risk_level,
        RiskLevel::Safe
    );

    // Pure cache container matches directly without double-reporting its children in `classify_tree`
    let tree_report = engine.classify_tree(&tree);
    let paths: Vec<&str> = tree_report.items.iter().map(|i| i.path.as_str()).collect();
    assert!(paths.contains(&r"C:\Users\Alice\AppData\Local\PureWebCache"));
    assert!(!paths.contains(&r"C:\Users\Alice\AppData\Local\PureWebCache\GPUCache"));
    assert!(paths.contains(&r"C:\Users\Alice\AppData\Roaming\MysteryAgent\Cache"));
    assert!(!paths.contains(&r"C:\Users\Alice\AppData\Roaming\MysteryAgent\Cache\Cache_Data"));
    assert!(paths.contains(&r"C:\Users\Alice\AppData\Roaming\MysteryAgent\GPUCache"));
    assert!(!paths.contains(&r"C:\Users\Alice\AppData\Roaming\MysteryAgent"));

    // Standalone GPUCache without sibling markers MUST NOT match
    assert!(!paths.contains(&r"C:\Users\Alice\AppData\Local\LoneTool\GPUCache"));
}

#[test]
fn fingerprint_ai_model_weights_enforces_ratio_and_never_marks_safe() {
    let mut b = SyntheticTreeBuilder::new();
    let users = b.add_dir(FRN_ROOT_DIR, "Users");
    let alice = b.add_dir(users, "Alice");
    let ai_root = b.add_dir(alice, "LocalAI");

    // 1. > 70% weights (80% across .gguf + .safetensors + .ckpt + .onnx) -> MUST match 🟠 Migrate
    let hit_dir = b.add_dir(ai_root, "模型仓库");
    b.add_file(hit_dir, "千问2.5-7B.gguf", 400 * 1024 * 1024);
    b.add_file(hit_dir, "flux.safetensors", 200 * 1024 * 1024);
    b.add_file(hit_dir, "sdxl.ckpt", 100 * 1024 * 1024);
    b.add_file(hit_dir, "encoder.onnx", 100 * 1024 * 1024);
    b.add_file(hit_dir, "tokenizer.json", 200 * 1024 * 1024);

    // 2. Exact 70.0% boundary -> MUST NOT match (spec requires strictly > 70%)
    let boundary_dir = b.add_dir(ai_root, "Exact70");
    b.add_file(boundary_dir, "model.gguf", 70 * 1024 * 1024);
    b.add_file(boundary_dir, "dataset.bin", 30 * 1024 * 1024);

    // 3. 71% -> MUST match 🟠 Migrate
    let above_dir = b.add_dir(ai_root, "JustAbove70");
    b.add_file(above_dir, "model.gguf", 71 * 1024 * 1024);
    b.add_file(above_dir, "dataset.bin", 29 * 1024 * 1024);

    let tree = b.build("C:");
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(RuleSet::new(), env).unwrap();

    // Structural container roots (`C:`, `C:\Users`, `C:\Users\Alice`) MUST NEVER match
    assert!(engine.classify_node(&tree, tree.root_id()).is_none());
    assert!(engine
        .classify_node(&tree, tree.find_by_path(r"C:\Users").unwrap())
        .is_none());
    assert!(engine
        .classify_node(&tree, tree.find_by_path(r"C:\Users\Alice").unwrap())
        .is_none());

    // `模型仓库` (80% weights) -> 🟠 Migrate, strictly NO Quarantine action!
    let hit_id = tree
        .find_by_path(r"C:\Users\Alice\LocalAI\模型仓库")
        .unwrap();
    let cls = engine
        .classify_node(&tree, hit_id)
        .expect("ai weights fingerprint match");
    assert_eq!(cls.category, RuleCategory::Ai);
    assert_eq!(cls.risk_level, RiskLevel::Migrate);
    assert_ne!(cls.risk_level, RiskLevel::Safe);
    assert_eq!(
        cls.origin,
        MatchOrigin::StructuralFingerprint {
            fingerprint: FingerprintKind::AiModelWeights
        }
    );
    assert!(
        !cls.actions
            .iter()
            .any(|a| matches!(a, RuleAction::Quarantine { .. })),
        "AI weights fingerprint must NEVER suggest Quarantine"
    );
    assert_eq!(
        cls.fingerprint_evidence.as_ref().unwrap().matched_ratio_bps,
        8000
    );
    assert_eq!(
        cls.fingerprint_evidence
            .as_ref()
            .unwrap()
            .matched_file_count,
        4
    );

    // Exact 70.0% does NOT match; 71.0% DOES match
    let exact70_id = tree
        .find_by_path(r"C:\Users\Alice\LocalAI\Exact70")
        .unwrap();
    assert!(engine.classify_node(&tree, exact70_id).is_none());

    let above70_id = tree
        .find_by_path(r"C:\Users\Alice\LocalAI\JustAbove70")
        .unwrap();
    assert_eq!(
        engine.classify_node(&tree, above70_id).unwrap().risk_level,
        RiskLevel::Migrate
    );
}

#[test]
fn fingerprint_logs_and_crash_dumps_enforces_ratio_volume_and_safety_guards() {
    let mut b = SyntheticTreeBuilder::new();
    let users = b.add_dir(FRN_ROOT_DIR, "Users");
    let alice = b.add_dir(users, "Alice");
    let appdata = b.add_dir(alice, "AppData");
    let local = b.add_dir(appdata, "Local");

    // 1. > 85% logs/dumps/tmp AND >= 50 MiB -> MUST match 🟢 Safe
    let big_logs = b.add_dir(local, "NoisyServiceLogs");
    b.add_file(big_logs, "runtime.log", 40 * 1024 * 1024);
    b.add_file(big_logs, "crash_01.dmp", 30 * 1024 * 1024);
    b.add_file(big_logs, "scratch.tmp", 20 * 1024 * 1024);
    b.add_file(big_logs, "manifest.json", 10 * 1024 * 1024); // 90% logs/dumps, 100 MiB total

    // 2. 95% logs but only 10 MiB (< default 50 MiB threshold) -> MUST NOT match
    let small_logs = b.add_dir(local, "SmallLogs");
    b.add_file(small_logs, "app.log", 10 * 1024 * 1024);

    // 3. Exact 85.0% logs at 100 MiB -> MUST NOT match (spec requires strictly > 85%)
    let exact85 = b.add_dir(local, "Exact85Logs");
    b.add_file(exact85, "a.log", 85 * 1024 * 1024);
    b.add_file(exact85, "data.bin", 15 * 1024 * 1024);

    // 4. 95% logs at 100 MiB BUT contains `settings.json` -> MUST NOT match (safety guard)
    let mixed_sensitive = b.add_dir(local, "LogsWithSettings");
    b.add_file(mixed_sensitive, "huge.log", 95 * 1024 * 1024);
    b.add_file(mixed_sensitive, "settings.json", 1024);

    // 5. Protected Windows directory with 100 MiB `.log` -> MUST NOT match generic fingerprint
    let windows = b.add_dir(FRN_ROOT_DIR, "Windows");
    let win_logs = b.add_dir(windows, "Logs");
    b.add_file(win_logs, "CBS.log", 100 * 1024 * 1024);

    let tree = b.build("C:");
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(RuleSet::new(), env).unwrap();

    let big_id = tree
        .find_by_path(r"C:\Users\Alice\AppData\Local\NoisyServiceLogs")
        .unwrap();
    let cls = engine
        .classify_node(&tree, big_id)
        .expect("logs/dumps fingerprint match");
    assert_eq!(cls.risk_level, RiskLevel::Safe);
    assert_eq!(
        cls.origin,
        MatchOrigin::StructuralFingerprint {
            fingerprint: FingerprintKind::LogsAndCrashDumps
        }
    );
    assert_eq!(
        cls.fingerprint_evidence.as_ref().unwrap().matched_ratio_bps,
        9000
    );
    assert!(cls
        .actions
        .iter()
        .any(|a| matches!(a, RuleAction::Quarantine { .. })));

    assert!(engine
        .classify_node(
            &tree,
            tree.find_by_path(r"C:\Users\Alice\AppData\Local\SmallLogs")
                .unwrap()
        )
        .is_none());
    assert!(engine
        .classify_node(
            &tree,
            tree.find_by_path(r"C:\Users\Alice\AppData\Local\Exact85Logs")
                .unwrap()
        )
        .is_none());
    assert!(engine
        .classify_node(
            &tree,
            tree.find_by_path(r"C:\Users\Alice\AppData\Local\LogsWithSettings")
                .unwrap()
        )
        .is_none());
    assert!(engine
        .classify_node(&tree, tree.find_by_path(r"C:\Windows\Logs").unwrap())
        .is_none());
}

#[test]
fn unified_classify_tree_prioritizes_yaml_rules_over_fingerprints() {
    let mut b = SyntheticTreeBuilder::new();
    let users = b.add_dir(FRN_ROOT_DIR, "Users");
    let alice = b.add_dir(users, "Alice");
    let appdata = b.add_dir(alice, "AppData");
    let local = b.add_dir(appdata, "Local");

    // Matched by YAML rule `ai-uv-cache` (even though inside it has huge `.log` files)
    let uv = b.add_dir(local, "uv");
    let uv_cache = b.add_dir(uv, "cache");
    b.add_file(uv_cache, "wheel.log", 80 * 1024 * 1024);

    // Unrecognized AI model folder -> caught by AI weights fingerprint
    let models = b.add_dir(alice, "MyUnknownModels");
    b.add_file(models, "llama3.gguf", 4 * 1024 * 1024 * 1024);

    // Unrecognized crash dump folder -> caught by Logs/Dumps fingerprint
    let crashes = b.add_dir(local, "UnknownCrashDumps");
    b.add_file(crashes, "app.dmp", 120 * 1024 * 1024);

    let tree = b.build("C:");
    let rules = parse_rules_yaml(SPEC_UV_RULE_YAML, RuleSource::Builtin, None).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(RuleSet::from_loaded(rules).unwrap(), env).unwrap();

    let report = engine.classify_tree(&tree);
    assert_eq!(report.yaml_match_count, 1);
    assert_eq!(report.fingerprint_match_count, 2);
    assert_eq!(report.items.len(), 3);

    let uv_item = report
        .items
        .iter()
        .find(|i| {
            i.path
                .eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\uv\cache")
        })
        .expect("uv cache classified by YAML");
    assert!(matches!(
        uv_item.origin,
        MatchOrigin::YamlRule { ref rule_id, .. } if rule_id == "ai-uv-cache"
    ));

    let model_item = report
        .items
        .iter()
        .find(|i| {
            i.path
                .eq_ignore_ascii_case(r"C:\Users\Alice\MyUnknownModels")
        })
        .expect("models classified by fingerprint");
    assert_eq!(model_item.risk_level, RiskLevel::Migrate);

    let crash_item = report
        .items
        .iter()
        .find(|i| {
            i.path
                .eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\UnknownCrashDumps")
        })
        .expect("crashes classified by fingerprint");
    assert_eq!(crash_item.risk_level, RiskLevel::Safe);
}

#[test]
fn rule_precedence_exclude_paths_and_min_size_threshold() {
    let yaml = r#"
rules:
  - id: wildcard-cache
    name: 通配缓存规则
    category: ai_dev
    risk_level: safe
    match:
      paths:
        - "%LOCALAPPDATA%\\Tools\\*\\cache"
      exclude_paths:
        - "%LOCALAPPDATA%\\Tools\\ProtectedTool\\cache"
      min_size_bytes: 1048576
    explain:
      summary: "工具缓存。"
      impact: "可重新生成。"
    actions:
      - type: quarantine
        label: "移入隔离区"
  - id: exact-special-cache
    name: 精确匹配高优先级规则
    category: ai_dev
    risk_level: command
    match:
      paths:
        - "%LOCALAPPDATA%\\Tools\\SpecialTool\\cache"
    explain:
      summary: "需使用专用命令清理。"
      impact: "更安全。"
    actions:
      - type: command
        label: "专用清理"
        template_id: "special_tool_clean"
  - id: forbidden-override
    name: 禁删最高安全优先级
    category: system
    risk_level: forbidden
    match:
      paths:
        - "%LOCALAPPDATA%\\Tools\\LockedTool\\*"
    explain:
      summary: "受保护目录。"
      impact: "不可清理。"
    actions: []
"#;
    let rules = parse_rules_yaml(yaml, RuleSource::Builtin, None).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(RuleSet::from_loaded(rules).unwrap(), env).unwrap();

    // `exclude_paths` suppresses match
    assert!(engine
        .match_path(r"C:\Users\Alice\AppData\Local\Tools\ProtectedTool\cache")
        .is_none());

    // `min_size_bytes` suppresses match below 1 MiB, activates at >= 1 MiB
    assert!(engine
        .match_path_with_size(
            r"C:\Users\Alice\AppData\Local\Tools\NormalTool\cache",
            512 * 1024
        )
        .is_none());
    assert_eq!(
        engine
            .match_path_with_size(
                r"C:\Users\Alice\AppData\Local\Tools\NormalTool\cache",
                2 * 1024 * 1024
            )
            .unwrap()
            .rule_id,
        "wildcard-cache"
    );

    // Exact match beats wildcard match
    assert_eq!(
        engine
            .match_path_with_size(
                r"C:\Users\Alice\AppData\Local\Tools\SpecialTool\cache",
                5 * 1024 * 1024
            )
            .unwrap()
            .rule_id,
        "exact-special-cache"
    );

    // Forbidden beats Safe even when both are wildcards
    let locked = engine
        .match_path_with_size(
            r"C:\Users\Alice\AppData\Local\Tools\LockedTool\cache",
            5 * 1024 * 1024,
        )
        .unwrap();
    assert_eq!(locked.rule_id, "forbidden-override");
    assert_eq!(locked.risk_level, RiskLevel::Forbidden);
}

#[test]
fn rev_r1_013_logs_fingerprint_never_swallows_yaml_ancestors_or_git_projects() {
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rule_set = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    // Build synthetic tree with:
    // 1. C:\Users\Alice\.ollama containing YAML-matched `models\llama3.gguf` (40 GB) + `server.log` (80 MiB)
    // 2. C:\Projects\my-app containing `.git\HEAD`, `src\main.rs`, and `logs\huge.log` (80 MiB)
    let mut tb = SyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users");
    let alice = tb.add_dir(users, "Alice");
    let ollama = tb.add_dir(alice, ".ollama");
    let ollama_models = tb.add_dir(ollama, "models");
    tb.add_file(ollama_models, "llama3.gguf", 40 * 1024 * 1024 * 1024);
    tb.add_file(ollama, "server.log", 80 * 1024 * 1024);

    let projects = tb.add_dir(FRN_ROOT_DIR, "Projects");
    let my_app = tb.add_dir(projects, "my-app");
    let dot_git = tb.add_dir(my_app, ".git");
    tb.add_file(dot_git, "HEAD", 64);
    let src_dir = tb.add_dir(my_app, "src");
    tb.add_file(src_dir, "main.rs", 4096);
    let app_logs = tb.add_dir(my_app, "logs");
    tb.add_file(app_logs, "huge.log", 80 * 1024 * 1024);

    // 3. Plain non-git work directory with sibling opaque `.bin` data + `logs\trace.log` (80 MiB):
    //    deepest-tight match must claim ONLY `logs`, never swallowing outer `CustomTool`.
    let custom_tool = tb.add_dir(projects, "CustomTool");
    tb.add_file(custom_tool, "opaque_state.bin", 1024 * 1024);
    let custom_logs = tb.add_dir(custom_tool, "logs");
    tb.add_file(custom_logs, "trace.log", 80 * 1024 * 1024);

    let tree = tb.build("C:");
    let report = engine.classify_tree(&tree);

    // `.ollama` MUST NOT be classified as Safe / LogsAndCrashDumps!
    assert!(
        !report
            .items
            .iter()
            .any(|i| i.path.eq_ignore_ascii_case(r"C:\Users\Alice\.ollama")),
        "`.ollama` parent of YAML-matched models must NEVER be matched as LogsAndCrashDumps: {:?}",
        report.items
    );
    assert!(
        report.items.iter().any(|i| i
            .path
            .eq_ignore_ascii_case(r"C:\Users\Alice\.ollama\models")
            && i.risk_level == RiskLevel::Migrate),
        "`.ollama\\models` must remain YAML Migrate rule"
    );

    // `C:\Projects\my-app` MUST NOT be classified as Safe / LogsAndCrashDumps!
    assert!(
        !report
            .items
            .iter()
            .any(|i| i.path.eq_ignore_ascii_case(r"C:\Projects\my-app")),
        "Git project root `C:\\Projects\\my-app` must NEVER be matched as Safe LogsAndCrashDumps"
    );
    // Only the tight `C:\Projects\my-app\logs` leaf directory should match LogsAndCrashDumps.
    assert!(
        report.items.iter().any(|i| {
            i.path.eq_ignore_ascii_case(r"C:\Projects\my-app\logs")
                && matches!(
                    i.origin,
                    MatchOrigin::StructuralFingerprint {
                        fingerprint: FingerprintKind::LogsAndCrashDumps
                    }
                )
        }),
        "tight inner `C:\\Projects\\my-app\\logs` should still be detected"
    );

    // `C:\Projects\CustomTool` must NOT be swallowed due to its `opaque_state.bin` sibling;
    // only `C:\Projects\CustomTool\logs` should match.
    assert!(
        !report
            .items
            .iter()
            .any(|i| i.path.eq_ignore_ascii_case(r"C:\Projects\CustomTool")),
        "outer `C:\\Projects\\CustomTool` with sibling data must NOT be swallowed by inner logs"
    );
    assert!(
        report.items.iter().any(|i| {
            i.path.eq_ignore_ascii_case(r"C:\Projects\CustomTool\logs")
                && matches!(
                    i.origin,
                    MatchOrigin::StructuralFingerprint {
                        fingerprint: FingerprintKind::LogsAndCrashDumps
                    }
                )
        }),
        "tight inner `C:\\Projects\\CustomTool\\logs` should be detected"
    );
}

#[test]
fn rev_r1_019_large_tree_classification_performance_regression() {
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rule_set = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    let mut tb = SyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users");
    let alice = tb.add_dir(users, "Alice");
    let local = tb.add_dir(alice, "AppData");
    let local_dir = tb.add_dir(local, "Local");
    let uv = tb.add_dir(local_dir, "uv");
    let uv_cache = tb.add_dir(uv, "cache");
    tb.add_file(uv_cache, "wheel.whl", 20 * 1024 * 1024);

    // Create 100,000 file nodes across 100 directories to ensure O(N) low-allocation classification.
    let work = tb.add_dir(FRN_ROOT_DIR, "BulkWork");
    for d in 0..100u32 {
        let dir_frn = tb.add_dir(work, &format!("bucket_{d:03}"));
        for f in 0..1000u32 {
            tb.add_file(dir_frn, &format!("item_{f:04}.bin"), 4096);
        }
    }

    let tree = tb.build("C:");
    assert!(tree.len() >= 100_000);

    let started = std::time::Instant::now();
    let report = engine.classify_tree(&tree);
    let elapsed = started.elapsed();

    assert!(
        report.items.iter().any(|i| i
            .path
            .eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\uv\cache")),
        "expected uv cache YAML rule match"
    );
    assert!(
        elapsed.as_secs() < 15,
        "100k-node tree classification regressed to {elapsed:?}"
    );

    // Also verify precompiled `**` literal prefix pruning still matches zero trailing segments
    // (`C:\Users\Alice\CustomRoot\**` matches `C:\Users\Alice\CustomRoot`, not `CustomRoot2`).
    let double_star_yaml = r#"
id: user-double-star-zero-seg
name: Double Star Zero Seg
category: ai_dev
risk_level: safe
match:
  paths:
    - "%USERPROFILE%\\CustomRoot\\**"
explain:
  summary: test
  impact: test
actions:
  - type: quarantine
    label: 清理
"#;
    let ds_rules = core_rules::parse_rules_yaml(double_star_yaml, RuleSource::User, None).unwrap();
    let ds_engine = CompiledRuleEngine::compile(
        RuleSet::from_loaded(ds_rules).unwrap(),
        EnvContext::from_user_profile(r"C:\Users\Alice"),
    )
    .unwrap();
    assert!(ds_engine.match_path(r"C:\Users\Alice\CustomRoot").is_some());
    assert!(ds_engine
        .match_path(r"C:\Users\Alice\CustomRoot\nested\a.bin")
        .is_some());
    assert!(ds_engine
        .match_path(r"C:\Users\Alice\CustomRoot2")
        .is_none());
}

#[test]
fn legacy_user_yaml_categories_ai_dev_and_im_deserialize_and_override_cleanly() {
    let sandbox = TempSandbox::new("legacy_category_compat");
    let builtin_dir = sandbox.path().join("builtin");
    let user_dir = sandbox.path().join("user");

    let builtin_social_yaml = r#"
rules:
  - id: im-wechat-cache
    name: 微信本地图片缓存
    category: social
    risk_level: safe
    match:
      paths:
        - "%USERPROFILE%\\Documents\\WeChat Files\\*\\FileStorage\\Cache"
    explain:
      summary: "微信图片缓存"
      impact: "可重建"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#;
    sandbox.write_file(r"builtin\social.yaml", builtin_social_yaml.as_bytes());

    // Legacy V1.0 personal YAML rules using `ai_dev` and `im` categories (including an override of `im-wechat-cache`).
    let legacy_user_yaml = r#"
rules:
  - id: user-legacy-ai-dev-cache
    name: 旧版 AI/Dev 自定义缓存规则
    category: ai_dev
    risk_level: safe
    match:
      paths:
        - "%LOCALAPPDATA%\\LegacyDevTool\\Cache"
    explain:
      summary: "V1.0 个人规则使用旧 ai_dev 分类"
      impact: "兼容加载后归入 dev"
    actions:
      - type: quarantine
        label: "移入隔离区"
  - id: im-wechat-cache
    name: 个人覆盖微信缓存规则（旧 im 分类）
    category: im
    risk_level: safe
    match:
      paths:
        - "%USERPROFILE%\\Documents\\WeChat Files\\*\\FileStorage\\Cache"
        - "%USERPROFILE%\\Documents\\WeChat Files\\*\\FileStorage\\CustomLegacyCache"
    explain:
      summary: "V1.0 个人覆盖规则使用旧 im 分类"
      impact: "兼容加载后归入 social"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#;
    sandbox.write_file(r"user\legacy_personal.yaml", legacy_user_yaml.as_bytes());

    let rule_set = load_rules_with_user_overrides(&builtin_dir, Some(&user_dir))
        .expect("legacy V1.0 personal YAML rules with ai_dev / im must load cleanly");
    assert_eq!(rule_set.len(), 2);

    let legacy_dev = rule_set
        .get("user-legacy-ai-dev-cache")
        .expect("legacy ai_dev rule present");
    assert_eq!(legacy_dev.source, RuleSource::User);
    assert_eq!(legacy_dev.definition.category, RuleCategory::Dev);
    let reserialized_dev = serde_yml::to_string(&legacy_dev.definition).unwrap();
    assert!(
        reserialized_dev.contains("category: dev"),
        "reserialized legacy ai_dev rule must emit canonical `dev`, got:\n{reserialized_dev}"
    );

    let legacy_im = rule_set
        .get("im-wechat-cache")
        .expect("legacy im override rule present");
    assert_eq!(legacy_im.source, RuleSource::User);
    assert_eq!(legacy_im.definition.category, RuleCategory::Social);
    let reserialized_im = serde_yml::to_string(&legacy_im.definition).unwrap();
    assert!(
        reserialized_im.contains("category: social"),
        "reserialized legacy im rule must emit canonical `social`, got:\n{reserialized_im}"
    );

    let env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set, env)
        .expect("compiled rule engine must accept legacy aliased user rules");

    let dev_hit = engine
        .match_path(r"C:\Users\DevAlice\AppData\Local\LegacyDevTool\Cache")
        .expect("legacy ai_dev path must match");
    assert_eq!(dev_hit.category, RuleCategory::Dev);

    let social_hit = engine
        .match_path(
            r"C:\Users\DevAlice\Documents\WeChat Files\wxid_test\FileStorage\CustomLegacyCache",
        )
        .expect("legacy im override path must match");
    assert_eq!(social_hit.category, RuleCategory::Social);
    assert_eq!(social_hit.source, RuleSource::User);
}

#[test]
fn non_system_drive_fingerprints_cover_ollama_blobs_video_frames_workspace_caches_and_quarantine_isolation(
) {
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rule_set = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    let mut tb = SyntheticTreeBuilder::new();

    // 1. Ollama custom non-system blobs store (`D:\AIModels\OllamaModels\blobs` + sibling `manifests`)
    let ai_models = tb.add_dir(FRN_ROOT_DIR, "AIModels");
    let ollama = tb.add_dir(ai_models, "OllamaModels");
    let _manifests = tb.add_dir(ollama, "manifests");
    let blobs = tb.add_dir(ollama, "blobs");
    tb.add_file(blobs, "sha256-1234567890abcdef", 4 * 1024 * 1024 * 1024);

    // 2. Video frame sequence intermediate dir (`>= 500` PNG frames, `>= 100 MiB`, `> 85%`)
    let video = tb.add_dir(FRN_ROOT_DIR, "VideoWork");
    let frames = tb.add_dir(video, "shot_01_frames");
    for i in 0..520u32 {
        tb.add_file(frames, &format!("frame_{i:04}.png"), 256 * 1024);
    }

    // 3. Custom Scoop caches (`CachedExtensionVSIXs`, `scoop\persist\nodejs\cache`) & workspace `.gocache-ci`, `.worktrees`
    let scoop = tb.add_dir(FRN_ROOT_DIR, "Scoop");
    let persist = tb.add_dir(scoop, "persist");
    let vscode = tb.add_dir(persist, "vscode");
    let vdata = tb.add_dir(vscode, "data");
    let udata = tb.add_dir(vdata, "user-data");
    let vsix = tb.add_dir(udata, "CachedExtensionVSIXs");
    tb.add_file(vsix, "ms-python.vsix", 50 * 1024 * 1024);

    let nodejs = tb.add_dir(persist, "nodejs");
    let node_cache = tb.add_dir(nodejs, "cache");
    tb.add_file(node_cache, "pack.tgz", 40 * 1024 * 1024);

    let repo = tb.add_dir(FRN_ROOT_DIR, "MyGoRepo");
    tb.add_file(repo, "go.mod", 512);
    let gocache = tb.add_dir(repo, ".gocache-ci");
    tb.add_file(gocache, "build_obj.a", 20 * 1024 * 1024);
    let worktrees = tb.add_dir(repo, ".worktrees");
    tb.add_file(worktrees, "feat.bin", 30 * 1024 * 1024);

    // 4. Oversized `.pdb` debug symbol (`>= 200 MiB`)
    let mongo = tb.add_dir(FRN_ROOT_DIR, "MongoBin");
    tb.add_file(mongo, "mongod.pdb", 250 * 1024 * 1024);

    // 5. Multi-version `ms-playwright` directory
    let pw = tb.add_dir(FRN_ROOT_DIR, "ms-playwright");
    let pw1 = tb.add_dir(pw, "chromium-1140");
    tb.add_file(pw1, "chrome.exe", 100 * 1024 * 1024);
    let pw2 = tb.add_dir(pw, "chromium-1243");
    tb.add_file(pw2, "chrome.exe", 110 * 1024 * 1024);

    // 6. `.DiskPulseQuarantine` internal Chromium cache MUST NEVER be classified as Safe!
    let qroot = tb.add_dir(FRN_ROOT_DIR, ".DiskPulseQuarantine");
    let qitem = tb.add_dir(qroot, "qrn-12345");
    let qprof = tb.add_dir(qitem, "bili-pub-edge-profile");
    let qcache = tb.add_dir(qprof, "Cache");
    let qcd = tb.add_dir(qcache, "Cache_Data");
    tb.add_file(qcd, "data_0", 20 * 1024 * 1024);
    let qgpu = tb.add_dir(qprof, "GPUCache");
    tb.add_file(qgpu, "index", 10 * 1024 * 1024);
    let qcode = tb.add_dir(qprof, "Code Cache");
    tb.add_file(qcode, "js", 10 * 1024 * 1024);

    let tree = tb.build("D:");
    let report = engine.classify_tree(&tree);

    let find_hit = |path: &str| {
        report
            .items
            .iter()
            .find(|i| i.path.eq_ignore_ascii_case(path))
    };

    let blobs_hit = find_hit(r"D:\AIModels\OllamaModels\blobs").expect("Ollama blobs hit");
    assert_eq!(blobs_hit.risk_level, RiskLevel::Migrate);
    assert!(matches!(
        blobs_hit.origin,
        MatchOrigin::StructuralFingerprint {
            fingerprint: FingerprintKind::AiModelWeights
        }
    ));

    let frames_hit = find_hit(r"D:\VideoWork\shot_01_frames").expect("video frames hit");
    assert_eq!(frames_hit.risk_level, RiskLevel::Migrate);
    assert!(matches!(
        frames_hit.origin,
        MatchOrigin::StructuralFingerprint {
            fingerprint: FingerprintKind::VideoFrameSequence
        }
    ));

    let vsix_hit = find_hit(r"D:\Scoop\persist\vscode\data\user-data\CachedExtensionVSIXs")
        .expect("Scoop VS Code VSIX cache hit");
    assert_eq!(vsix_hit.risk_level, RiskLevel::Safe);

    let node_hit = find_hit(r"D:\Scoop\persist\nodejs\cache").expect("Scoop nodejs cache hit");
    assert_eq!(node_hit.risk_level, RiskLevel::Safe);

    let go_hit = find_hit(r"D:\MyGoRepo\.gocache-ci").expect("workspace .gocache-ci hit");
    assert_eq!(go_hit.risk_level, RiskLevel::Safe);

    let wt_hit = find_hit(r"D:\MyGoRepo\.worktrees").expect("workspace .worktrees hit");
    assert_eq!(wt_hit.risk_level, RiskLevel::Migrate);

    let pdb_hit = find_hit(r"D:\MongoBin\mongod.pdb").expect("oversized .pdb hit");
    assert_eq!(pdb_hit.risk_level, RiskLevel::Migrate);

    let pw_hit = find_hit(r"D:\ms-playwright").expect("multi-version ms-playwright hit");
    assert_eq!(pw_hit.risk_level, RiskLevel::Migrate);

    assert!(
        !report
            .items
            .iter()
            .any(|i| i.path.to_ascii_lowercase().contains(".diskpulsequarantine")),
        "items inside .DiskPulseQuarantine MUST NEVER be classified: {:?}",
        report.items
    );
}

#[test]
fn review_fixes_jetbrains_nested_plugin_zip_not_safe_and_include_system_preserves_blacklist() {
    use core_rules::{
        discover_duplicate_files_with_system_scope, DuplicateDiscoveryConfig,
        DuplicateExclusionFilter, ProtectedBlacklist,
    };

    // 1. JetBrains plugin zip fingerprint MUST match direct `plugins\*.zip` only,
    //    and MUST NEVER classify nested runtime zips under `plugins\<PluginName>\...\*.zip` as Safe.
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rule_set = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(rule_set, env.clone()).unwrap();

    let mut tb = SyntheticTreeBuilder::new();
    let jb = tb.add_dir(FRN_ROOT_DIR, "JetBrains");
    let idea = tb.add_dir(jb, "IntelliJIdea2025.1");
    let plugins = tb.add_dir(idea, "plugins");
    tb.add_file(plugins, "downloaded-plugin-cache.zip", 12 * 1024 * 1024);
    let my_plugin = tb.add_dir(plugins, "MyInstalledPlugin");
    let lib_dir = tb.add_dir(my_plugin, "lib");
    tb.add_file(lib_dir, "bundled-templates.zip", 15 * 1024 * 1024);

    let tree = tb.build("D:");
    let report = engine.classify_tree(&tree);
    assert!(
        report.items.iter().any(|i| {
            i.path.eq_ignore_ascii_case(
                r"D:\JetBrains\IntelliJIdea2025.1\plugins\downloaded-plugin-cache.zip",
            ) && i.risk_level == RiskLevel::Safe
        }),
        "direct plugins\\*.zip cache archive must match Safe"
    );
    assert!(
        !report.items.iter().any(|i| {
            i.path
                .to_ascii_lowercase()
                .contains("bundled-templates.zip")
        }),
        "nested runtime zip inside plugins\\<PluginName>\\lib\\ must NEVER be classified as Safe: {:?}",
        report.items
    );

    // 2. DuplicateExclusionFilter with `include_system_and_app_dirs = true` opens up
    //    `Program Files`, while STILL strictly enforcing ProtectedBlacklist (WinSxS, WindowsApps,
    //    Packages, OneDrive, WSL) and anti-cheat guards.
    let blacklist = ProtectedBlacklist::from_env(&env);
    let default_filter = DuplicateExclusionFilter::new(&env, &blacklist, &[], false);
    let system_filter = DuplicateExclusionFilter::new(&env, &blacklist, &[], true);

    assert!(default_filter.is_dir_excluded(r"C:\Program Files\MyApp", "MyApp"));
    assert!(
        !system_filter.is_dir_excluded(r"C:\Program Files\MyApp", "MyApp"),
        "include_system_and_app_dirs=true should allow scanning Program Files app dirs"
    );
    assert!(
        system_filter.is_dir_excluded(r"C:\Windows\WinSxS", "WinSxS"),
        "WinSxS MUST remain excluded even when include_system_and_app_dirs=true"
    );
    assert!(
        system_filter.is_dir_excluded(r"C:\Program Files\WindowsApps", "WindowsApps"),
        "WindowsApps MUST remain excluded even when include_system_and_app_dirs=true"
    );
    assert!(
        system_filter.is_dir_excluded(r"C:\Users\Alice\AppData\Local\Packages", "Packages"),
        "AppData\\Local\\Packages MUST remain excluded even when include_system_and_app_dirs=true"
    );
    assert!(
        system_filter.is_file_excluded(r"C:\Windows\System32\kernel32.dll"),
        "delete-forbidden OS files MUST remain excluded even when include_system_and_app_dirs=true"
    );
    assert!(
        system_filter.is_file_excluded(r"C:\hiberfil.sys"),
        "system core files MUST remain excluded even when include_system_and_app_dirs=true"
    );

    // End-to-end check on `discover_duplicate_files_with_system_scope` ensures WinSxS is skipped
    // without touching disk files.
    let mut c_tb = SyntheticTreeBuilder::new();
    let win = c_tb.add_dir(FRN_ROOT_DIR, "Windows");
    let winsxs = c_tb.add_dir(win, "WinSxS");
    c_tb.add_file(winsxs, "dup_a.dll", 2 * 1024 * 1024);
    c_tb.add_file(winsxs, "dup_b.dll", 2 * 1024 * 1024);
    let c_tree = c_tb.build("C:");
    let dup_rep = discover_duplicate_files_with_system_scope(
        &c_tree,
        &env,
        &blacklist,
        &DuplicateDiscoveryConfig::default(),
        true,
    )
    .unwrap();
    assert!(
        dup_rep.groups.is_empty(),
        "WinSxS duplicates must never surface even with include_system_and_app_dirs=true"
    );
}

#[test]
fn benchmark_200_plus_builtin_rules_large_tree_classification_and_equivalence() {
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rule_set = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    assert!(rule_set.len() >= 200);
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    // Build a realistic 100,000+ node Windows developer C: drive with hits across exact, wildcard,
    // `**` glob, Unicode, and protected credential/DB paths.
    let mut tb = SyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users");
    let alice = tb.add_dir(users, "Alice");
    let appdata = tb.add_dir(alice, "AppData");
    let local = tb.add_dir(appdata, "Local");
    let roaming = tb.add_dir(appdata, "Roaming");

    // 1. Exact Safe cache: uv\cache
    let uv = tb.add_dir(local, "uv");
    let uv_cache = tb.add_dir(uv, "cache");
    tb.add_file(uv_cache, "wheel.whl", 20 * 1024 * 1024);

    // 2. Wildcard rule: JetBrains\RustRover2026.1\jcef_cache & caches
    let jb = tb.add_dir(local, "JetBrains");
    let rr = tb.add_dir(jb, "RustRover2026.1");
    let jcef = tb.add_dir(rr, "jcef_cache");
    tb.add_file(jcef, "data_0", 12 * 1024 * 1024);

    // 3. `**` wildcard rule: containers\podman\machine\wsl\wsldist\ext4.vhdx
    let containers = tb.add_dir(local, "containers");
    let podman = tb.add_dir(containers, "podman");
    let machine = tb.add_dir(podman, "machine");
    let wsl = tb.add_dir(machine, "wsl");
    let dist = tb.add_dir(wsl, "wsldist");
    tb.add_file(dist, "ext4.vhdx", 50 * 1024 * 1024);

    // 4. Forbidden credential root & safe browser wildcard
    let ssh = tb.add_dir(alice, ".ssh");
    tb.add_file(ssh, "id_ed25519", 4096);
    let zen = tb.add_dir(local, "zen");
    let zen_prof = tb.add_dir(zen, "Profiles");
    let zen_def = tb.add_dir(zen_prof, "p1.default");
    let zen_c2 = tb.add_dir(zen_def, "cache2");
    tb.add_file(zen_c2, "entry.bin", 8 * 1024 * 1024);

    // 5. Roaming Figma cache + Unicode user sibling subtree
    let figma = tb.add_dir(roaming, "Figma");
    let figma_gpu = tb.add_dir(figma, "GPUCache");
    tb.add_file(figma_gpu, "shader.bin", 6 * 1024 * 1024);
    let unicode_proj = tb.add_dir(alice, "项目源码_Ümlaut");
    for f in 0..200u32 {
        tb.add_file(unicode_proj, &format!("模块_{f:03}.rs"), 4096);
    }

    // 6. Bulk developer workspace (50,000 files under C:\Users\Alice\Projects) + BulkWork (50,000 files)
    let projects = tb.add_dir(alice, "Projects");
    for d in 0..50u32 {
        let repo = tb.add_dir(projects, &format!("repo_{d:02}"));
        for f in 0..1000u32 {
            tb.add_file(repo, &format!("src_{f:04}.rs"), 4096);
        }
    }
    let work = tb.add_dir(FRN_ROOT_DIR, "BulkWork");
    for d in 0..50u32 {
        let bucket = tb.add_dir(work, &format!("bucket_{d:02}"));
        for f in 0..1000u32 {
            tb.add_file(bucket, &format!("item_{f:04}.bin"), 4096);
        }
    }

    let tree = tb.build("C:");
    assert!(tree.len() >= 100_000);

    let started = std::time::Instant::now();
    let report = engine.classify_tree(&tree);
    let elapsed = started.elapsed();
    let nodes_per_sec = tree.len() as f64 / elapsed.as_secs_f64().max(1e-6);
    eprintln!(
        "[bench core-rules] rules={} nodes={} classify_tree={:.1}ms ({:.0} nodes/sec) yaml_hits={}",
        engine.diagnostics().loaded_rule_count,
        tree.len(),
        elapsed.as_secs_f64() * 1000.0,
        nodes_per_sec,
        report.yaml_match_count
    );

    // Verify all expected exact, wildcard, `**`, and forbidden rules matched.
    let matched_ids: std::collections::HashSet<&str> = report
        .items
        .iter()
        .filter_map(|i| match &i.origin {
            MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.as_str()),
            _ => None,
        })
        .collect();
    for expected_id in [
        "ai-uv-cache",
        "dev-jetbrains-jcef-caches",
        "dev-podman-machine",
        "dev-credentials-ssh-gpg",
        "browser-zen-cache",
        "ent-figma-cache",
    ] {
        assert!(
            matched_ids.contains(expected_id),
            "expected '{expected_id}' in classify_tree results; got {matched_ids:?}"
        );
    }

    // Strict equivalence check: every YAML match from fast `classify_tree` (incremental `norm_buf`
    // + 2/4-segment wildcard bucketing) must agree 100% with direct `match_path_with_size` across
    // all directories and all matched nodes.
    let fast_yaml_by_node: std::collections::HashMap<core_mft::NodeId, String> = report
        .items
        .iter()
        .filter_map(|i| match &i.origin {
            MatchOrigin::YamlRule { rule_id, .. } => Some((i.node_id, rule_id.clone())),
            _ => None,
        })
        .collect();
    for (nid, node) in tree.iter_preorder() {
        if node.is_dir || fast_yaml_by_node.contains_key(&nid) {
            let full = tree.full_path(nid);
            let direct = engine
                .match_path_with_size(&full, node.allocated_bytes)
                .map(|m| m.rule_id);
            let fast = fast_yaml_by_node.get(&nid).cloned();
            assert_eq!(
                fast, direct,
                "classify_tree fast path diverged from match_path_with_size on '{full}'"
            );
        }
    }

    assert!(
        elapsed.as_secs() < 10,
        "100k-node 200+ rule classification regressed to {elapsed:?}"
    );
}

#[test]
fn wildcard_bucketing_trailing_whitespace_norm_buf_and_forbidden_ancestor_guardrails() {
    // 1. Extreme wildcard bucketing edge cases:
    //    - `?` in segment 1 (`?:/...`) and segment 2 (`C:\?sers\...`) -> unbucketed
    //    - `**` at segment 2 (`C:\**`), segment 3 (`C:\Alpha\**`), segment 4 (`C:\Users\Üser\AppData\**`)
    //    - UNC path (`\\filesrv\share\*\cache`)
    //    - Mixed-case non-ASCII (`C:\Users\Üser\Cache`)
    let yaml = r#"
rules:
  - id: wc-seg1-qmark
    name: Seg1 Question Mark
    category: dev
    risk_level: migrate
    match:
      paths:
        - "?:\\TempBuild\\*"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: native_move
        label: "m"
        guide: "m"
  - id: wc-seg2-double-star
    name: Seg2 Double Star
    category: dev
    risk_level: migrate
    match:
      paths:
        - "D:\\**\\ephemeral_cache"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: native_move
        label: "m"
        guide: "m"
  - id: wc-seg3-double-star
    name: Seg3 Double Star (prefix2 bucket)
    category: dev
    risk_level: migrate
    match:
      paths:
        - "C:\\Workspace\\**\\tmp_artifacts"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: native_move
        label: "m"
        guide: "m"
  - id: wc-seg5-double-star-unicode
    name: Seg5 Double Star Unicode (prefix4 bucket)
    category: dev
    risk_level: migrate
    match:
      paths:
        - "C:\\Users\\Üser\\AppData\\Local\\**\\shader_tmp"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: native_move
        label: "m"
        guide: "m"
  - id: wc-unc-cache
    name: UNC Wildcard Cache
    category: dev
    risk_level: migrate
    match:
      paths:
        - "\\\\filesrv\\share\\*\\cache"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: native_move
        label: "m"
        guide: "m"
  - id: exact-trailing-space-trap
    name: Trailing Space Trap
    category: dev
    risk_level: safe
    match:
      paths:
        - "C:\\Dir\\cache"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: quarantine
        label: "q"
"#;
    let rules = parse_rules_yaml(yaml, RuleSource::User, None).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Üser");
    let engine = CompiledRuleEngine::compile(RuleSet::from_loaded(rules).unwrap(), env).unwrap();

    // Direct match checks across all bucket classes (unbucketed, prefix2, prefix4, UNC, Unicode)
    assert_eq!(
        engine.match_path(r"E:\TempBuild\job1").unwrap().rule_id,
        "wc-seg1-qmark"
    );
    assert_eq!(
        engine
            .match_path(r"D:\a\b\c\ephemeral_cache")
            .unwrap()
            .rule_id,
        "wc-seg2-double-star"
    );
    assert_eq!(
        engine.match_path(r"D:\ephemeral_cache").unwrap().rule_id,
        "wc-seg2-double-star"
    );
    assert_eq!(
        engine
            .match_path(r"C:\Workspace\tmp_artifacts")
            .unwrap()
            .rule_id,
        "wc-seg3-double-star"
    );
    assert_eq!(
        engine
            .match_path(r"C:\Workspace\nested\deep\tmp_artifacts")
            .unwrap()
            .rule_id,
        "wc-seg3-double-star"
    );
    assert_eq!(
        engine
            .match_path(r"C:\Users\üser\AppData\Local\shader_tmp")
            .unwrap()
            .rule_id,
        "wc-seg5-double-star-unicode"
    );
    assert_eq!(
        engine
            .match_path(r"C:\Users\ÜSER\AppData\Local\ToolA\v2\shader_tmp")
            .unwrap()
            .rule_id,
        "wc-seg5-double-star-unicode"
    );
    assert_eq!(
        engine
            .match_path(r"\\FILESRV\Share\Proj1\Cache")
            .unwrap()
            .rule_id,
        "wc-unc-cache"
    );

    // 2. Trailing-whitespace parent directory (`C:\Dir \cache`) MUST NOT collapse into
    //    `c:\dir\cache` in `classify_tree`'s incremental `norm_buf` and falsely trigger
    //    `exact-trailing-space-trap`!
    let mut tb = SyntheticTreeBuilder::new();
    let dir_ws = tb.add_dir(FRN_ROOT_DIR, "Dir ");
    let ws_cache = tb.add_dir(dir_ws, "cache");
    tb.add_file(ws_cache, "secret.dat", 4096);
    let real_dir = tb.add_dir(FRN_ROOT_DIR, "Dir");
    let real_cache = tb.add_dir(real_dir, "cache");
    tb.add_file(real_cache, "junk.dat", 4096);
    let ws_tree = tb.build("C:");

    let ws_report = engine.classify_tree(&ws_tree);
    let matched_paths: Vec<&str> = ws_report.items.iter().map(|i| i.path.as_str()).collect();
    assert!(
        matched_paths.contains(&r"C:\Dir\cache"),
        "expected C:\\Dir\\cache to match"
    );
    assert!(
        !matched_paths.contains(&r"C:\Dir \cache"),
        "trailing-whitespace parent C:\\Dir \\cache must NOT be corrupted into C:\\Dir\\cache! got {matched_paths:?}"
    );
    for (nid, node) in ws_tree.iter_preorder() {
        let full = ws_tree.full_path(nid);
        let direct = engine
            .match_path_with_size(&full, node.allocated_bytes)
            .map(|m| m.rule_id);
        let fast = ws_report
            .items
            .iter()
            .find(|i| i.node_id == nid)
            .and_then(|i| match &i.origin {
                MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
                _ => None,
            });
        assert_eq!(fast, direct, "divergence on '{full}'");
    }

    // 3. `classify_node` MUST mirror `classify_tree` and refuse to fire Safe structural
    //    fingerprints (`ChromiumElectronCache` / `LogsAndCrashDumps`) inside a `Forbidden`
    //    YAML ancestor (e.g. Bitwarden password vault or `.ssh`).
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let builtin_rules = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let builtin_engine = CompiledRuleEngine::compile(
        builtin_rules,
        EnvContext::from_user_profile(r"C:\Users\Alice"),
    )
    .unwrap();

    let mut fb = SyntheticTreeBuilder::new();
    let users = fb.add_dir(FRN_ROOT_DIR, "Users");
    let alice = fb.add_dir(users, "Alice");
    let appdata = fb.add_dir(alice, "AppData");
    let roaming = fb.add_dir(appdata, "Roaming");
    let bitwarden = fb.add_dir(roaming, "Bitwarden");
    let bw_gpu = fb.add_dir(bitwarden, "GPUCache");
    let bw_code = fb.add_dir(bitwarden, "Code Cache");
    fb.add_file(bw_gpu, "data_0", 4 * 1024 * 1024);
    fb.add_file(bw_code, "js_0", 4 * 1024 * 1024);
    let ssh = fb.add_dir(alice, ".ssh");
    let ssh_logs = fb.add_dir(ssh, "debug_logs");
    fb.add_file(ssh_logs, "ssh.log", 80 * 1024 * 1024);
    let ftree = fb.build("C:");

    let bw_root_id = ftree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\Bitwarden")
        .unwrap();
    assert_eq!(
        builtin_engine
            .classify_node(&ftree, bw_root_id)
            .unwrap()
            .risk_level,
        RiskLevel::Forbidden
    );
    let bw_gpu_id = ftree
        .find_by_path(r"C:\Users\Alice\AppData\Roaming\Bitwarden\GPUCache")
        .unwrap();
    assert!(
        builtin_engine.classify_node(&ftree, bw_gpu_id).is_none(),
        "classify_node must NEVER fire Safe Chromium fingerprint inside Forbidden Bitwarden directory"
    );
    let ssh_logs_id = ftree
        .find_by_path(r"C:\Users\Alice\.ssh\debug_logs")
        .unwrap();
    assert!(
        builtin_engine.classify_node(&ftree, ssh_logs_id).is_none(),
        "classify_node must NEVER fire Safe LogsAndCrashDumps fingerprint inside Forbidden .ssh directory"
    );
}

#[test]
fn unity_project_library_and_package_cache_positive_and_strict_negative_guardrails() {
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let builtin_rules = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(builtin_rules, env).unwrap();

    // --- Part A: Positive Unity project layouts on D: and under C:\Users\Alice\Documents ---
    let mut d_tb = SyntheticTreeBuilder::new();

    // 1. Modern Unity project with realistic UPM package containing `Extensions/` and `settings.json`
    //    (must NOT be blocked by Chromium's `has_sensitive_marker`, while source/config stay untouched).
    let g1 = d_tb.add_dir(FRN_ROOT_DIR, "UnityGameModern");
    let g1_assets = d_tb.add_dir(g1, "Assets");
    let g1_scripts = d_tb.add_dir(g1_assets, "Scripts");
    d_tb.add_file(g1_scripts, "Player.cs", 16 * 1024);
    let g1_ps = d_tb.add_dir(g1, "ProjectSettings");
    d_tb.add_file(g1_ps, "ProjectVersion.txt", 128);
    d_tb.add_file(g1_ps, "ProjectSettings.asset", 64 * 1024);
    let g1_pkgs = d_tb.add_dir(g1, "Packages");
    d_tb.add_file(g1_pkgs, "manifest.json", 4096);
    d_tb.add_file(g1_pkgs, "packages-lock.json", 32 * 1024);
    let g1_us = d_tb.add_dir(g1, "UserSettings");
    d_tb.add_file(g1_us, "EditorUserSettings.asset", 8192);
    let g1_lib = d_tb.add_dir(g1, "Library");
    d_tb.add_file(g1_lib, "ArtifactDB", 12 * 1024 * 1024);
    let g1_art = d_tb.add_dir(g1_lib, "Artifacts");
    d_tb.add_file(g1_art, "asset_blob.bin", 300 * 1024 * 1024);
    let g1_asm = d_tb.add_dir(g1_lib, "ScriptAssemblies");
    d_tb.add_file(g1_asm, "Assembly-CSharp.dll", 4 * 1024 * 1024);
    let g1_pc = d_tb.add_dir(g1_lib, "PackageCache");
    let g1_ugui = d_tb.add_dir(g1_pc, "com.unity.ugui@1.0.0");
    let g1_ugui_rt = d_tb.add_dir(g1_ugui, "Runtime");
    let g1_ugui_ext = d_tb.add_dir(g1_ugui_rt, "Extensions");
    d_tb.add_file(g1_ugui_ext, "ButtonExt.cs", 256 * 1024);
    d_tb.add_file(g1_ugui_rt, "settings.json", 4096);
    d_tb.add_file(g1_pc, "urp_bundle.bin", 80 * 1024 * 1024);

    // 2. Legacy Unity project (no Packages/ dir; uses ProjectSettings.asset + Library/metadata)
    let g2 = d_tb.add_dir(FRN_ROOT_DIR, "UnityGameLegacy");
    let g2_assets = d_tb.add_dir(g2, "Assets");
    d_tb.add_file(g2_assets, "Main.unity", 128 * 1024);
    let g2_ps = d_tb.add_dir(g2, "ProjectSettings");
    d_tb.add_file(g2_ps, "ProjectSettings.asset", 32 * 1024);
    let g2_lib = d_tb.add_dir(g2, "Library");
    let g2_meta = d_tb.add_dir(g2_lib, "metadata");
    d_tb.add_file(g2_meta, "00000001", 40 * 1024 * 1024);
    d_tb.add_file(g2_lib, "assetDatabase3", 2 * 1024 * 1024);

    // 3. Unity project whose Library contains ONLY PackageCache (and ProjectSettings + Packages/manifest.json)
    let g3 = d_tb.add_dir(FRN_ROOT_DIR, "UnityPackageCacheOnly");
    let g3_assets = d_tb.add_dir(g3, "Assets");
    d_tb.add_file(g3_assets, "Scene.unity", 16 * 1024);
    let _g3_ps = d_tb.add_dir(g3, "ProjectSettings");
    let g3_pkgs = d_tb.add_dir(g3, "Packages");
    d_tb.add_file(g3_pkgs, "manifest.json", 2048);
    let g3_lib = d_tb.add_dir(g3, "Library");
    let g3_pc = d_tb.add_dir(g3_lib, "PackageCache");
    let g3_tmp = d_tb.add_dir(g3_pc, "com.unity.textmeshpro@3.0.6");
    d_tb.add_file(g3_tmp, "TMP.dll", 25 * 1024 * 1024);

    // --- Part B: Strict negative non-Unity `Library` directories on D: ---
    // 4. Steam Library & Steam\Library
    let steam_lib = d_tb.add_dir(FRN_ROOT_DIR, "SteamLibrary");
    let steam_apps = d_tb.add_dir(steam_lib, "steamapps");
    d_tb.add_file(steam_apps, "game.pak", 200 * 1024 * 1024);
    let steam_root = d_tb.add_dir(FRN_ROOT_DIR, "Steam");
    let steam_sub_lib = d_tb.add_dir(steam_root, "Library");
    let steam_sub_apps = d_tb.add_dir(steam_sub_lib, "steamapps");
    d_tb.add_file(steam_sub_apps, "appmanifest.acf", 64 * 1024);

    // 5. DaVinci Resolve Project Library & DaVinci\Library
    let davinci = d_tb.add_dir(FRN_ROOT_DIR, "DaVinci");
    let dv_proj_lib = d_tb.add_dir(davinci, "Project Library");
    let dv_res = d_tb.add_dir(dv_proj_lib, "Resolve Projects");
    d_tb.add_file(dv_res, "project.db", 50 * 1024 * 1024);
    let dv_lib = d_tb.add_dir(davinci, "Library");
    let dv_lib_res = d_tb.add_dir(dv_lib, "Resolve Projects");
    d_tb.add_file(dv_lib_res, "project.db", 50 * 1024 * 1024);

    // 6. Generic repo with Assets/ + Library/Artifacts/ but NO ProjectSettings/
    let no_ps = d_tb.add_dir(FRN_ROOT_DIR, "GenericWebRepo");
    let no_ps_assets = d_tb.add_dir(no_ps, "Assets");
    d_tb.add_file(no_ps_assets, "logo.svg", 4096);
    let no_ps_lib = d_tb.add_dir(no_ps, "Library");
    let no_ps_art = d_tb.add_dir(no_ps_lib, "Artifacts");
    d_tb.add_file(no_ps_art, "bundle.js", 20 * 1024 * 1024);

    // 7. Generic repo with Assets/ + non-Unity ProjectSettings/readme.txt + Library/PackageCache
    let fake_ps = d_tb.add_dir(FRN_ROOT_DIR, "FakeUnityProject");
    let fake_assets = d_tb.add_dir(fake_ps, "Assets");
    d_tb.add_file(fake_assets, "icon.png", 4096);
    let fake_ps_dir = d_tb.add_dir(fake_ps, "ProjectSettings");
    d_tb.add_file(fake_ps_dir, "readme.txt", 512);
    let fake_lib = d_tb.add_dir(fake_ps, "Library");
    let fake_pc = d_tb.add_dir(fake_lib, "PackageCache");
    d_tb.add_file(fake_pc, "archive.tar", 30 * 1024 * 1024);

    // 8. Real Unity root whose Library has NO Unity Library markers (custom user files only)
    let no_lib_marker = d_tb.add_dir(FRN_ROOT_DIR, "UnityNoLibraryMarkers");
    let nlm_assets = d_tb.add_dir(no_lib_marker, "Assets");
    d_tb.add_file(nlm_assets, "Game.cs", 1024);
    let nlm_ps = d_tb.add_dir(no_lib_marker, "ProjectSettings");
    d_tb.add_file(nlm_ps, "ProjectVersion.txt", 64);
    let nlm_lib = d_tb.add_dir(no_lib_marker, "Library");
    d_tb.add_file(nlm_lib, "personal_notes.txt", 10 * 1024 * 1024);

    // 9. Unity Library tainted with secrets / VCS (`.git`, `.ssh\id_rsa`, `.env`, `vault.kdbx`, `wallet.dat`)
    for (proj_name, add_secret) in [
        (
            "UnitySecretGit",
            Box::new(|tb: &mut SyntheticTreeBuilder, lib: u64| {
                let g = tb.add_dir(lib, ".git");
                tb.add_file(g, "HEAD", 64);
            }) as Box<dyn Fn(&mut SyntheticTreeBuilder, u64)>,
        ),
        (
            "UnitySecretSsh",
            Box::new(|tb: &mut SyntheticTreeBuilder, lib: u64| {
                let s = tb.add_dir(lib, ".ssh");
                tb.add_file(s, "id_rsa", 2048);
            }),
        ),
        (
            "UnitySecretEnv",
            Box::new(|tb: &mut SyntheticTreeBuilder, lib: u64| {
                tb.add_file(lib, ".env", 256);
            }),
        ),
        (
            "UnitySecretVault",
            Box::new(|tb: &mut SyntheticTreeBuilder, lib: u64| {
                tb.add_file(lib, "vault.kdbx", 1024);
            }),
        ),
        (
            "UnitySecretWallet",
            Box::new(|tb: &mut SyntheticTreeBuilder, lib: u64| {
                tb.add_file(lib, "wallet.dat", 4096);
            }),
        ),
    ] {
        let p = d_tb.add_dir(FRN_ROOT_DIR, proj_name);
        let pa = d_tb.add_dir(p, "Assets");
        d_tb.add_file(pa, "Main.cs", 1024);
        let pps = d_tb.add_dir(p, "ProjectSettings");
        d_tb.add_file(pps, "ProjectVersion.txt", 64);
        let plib = d_tb.add_dir(p, "Library");
        let part = d_tb.add_dir(plib, "Artifacts");
        d_tb.add_file(part, "cache.bin", 20 * 1024 * 1024);
        add_secret(&mut d_tb, plib);
    }

    // 10. Empty Unity Library (0 bytes) must not fire
    let empty_u = d_tb.add_dir(FRN_ROOT_DIR, "UnityEmptyLibrary");
    let eu_a = d_tb.add_dir(empty_u, "Assets");
    d_tb.add_file(eu_a, "Main.cs", 1024);
    let eu_ps = d_tb.add_dir(empty_u, "ProjectSettings");
    d_tb.add_file(eu_ps, "ProjectVersion.txt", 64);
    let eu_lib = d_tb.add_dir(empty_u, "Library");
    let _eu_art = d_tb.add_dir(eu_lib, "Artifacts");

    let d_tree = d_tb.build("D:");
    let d_report = engine.classify_tree(&d_tree);

    let find_d = |path: &str| {
        d_report
            .items
            .iter()
            .find(|i| i.path.eq_ignore_ascii_case(path))
    };

    // Assert positive hits on D:
    let modern_lib = find_d(r"D:\UnityGameModern\Library").expect("UnityGameModern\\Library hit");
    assert_eq!(modern_lib.risk_level, RiskLevel::Migrate);
    assert_eq!(modern_lib.category, RuleCategory::Dev);
    assert!(matches!(
        modern_lib.origin,
        MatchOrigin::StructuralFingerprint {
            fingerprint: FingerprintKind::WorkspaceTempAndCaches
        }
    ));
    assert!(
        !modern_lib.actions.is_empty()
            && modern_lib
                .actions
                .iter()
                .all(|a| matches!(a, RuleAction::NativeMove { .. })),
        "Unity Library must ONLY recommend NativeMove manual review (never Quarantine/Migrate): {:?}",
        modern_lib.actions
    );
    let modern_ev = modern_lib
        .fingerprint_evidence
        .as_ref()
        .expect("fingerprint_evidence present");
    assert!(modern_ev
        .matched_markers
        .iter()
        .any(|m| m == "Library/PackageCache"));
    assert!(modern_ev
        .matched_markers
        .iter()
        .any(|m| m == "Library/Artifacts"));

    // Whole-tree pass MUST NOT double-count Library\PackageCache beneath matched Library
    assert!(
        find_d(r"D:\UnityGameModern\Library\PackageCache").is_none(),
        "classify_tree must not double-report Library\\PackageCache when outer Library matched"
    );

    // Direct node inspection (`classify_node`) MUST recognize `Library\PackageCache` individually
    let pc_id = d_tree
        .find_by_path(r"D:\UnityGameModern\Library\PackageCache")
        .unwrap();
    let pc_cls = engine
        .classify_node(&d_tree, pc_id)
        .expect("direct classify_node on Unity Library\\PackageCache must match");
    assert_eq!(pc_cls.risk_level, RiskLevel::Migrate);
    assert_eq!(pc_cls.category, RuleCategory::Dev);
    assert!(pc_cls
        .actions
        .iter()
        .all(|a| matches!(a, RuleAction::NativeMove { .. })));
    assert!(pc_cls
        .fingerprint_evidence
        .as_ref()
        .unwrap()
        .matched_markers
        .iter()
        .any(|m| m == "Library/PackageCache"));

    // Legacy & PackageCache-only Unity projects also match Library (+ direct PackageCache)
    let legacy_lib = find_d(r"D:\UnityGameLegacy\Library").expect("UnityGameLegacy\\Library hit");
    assert_eq!(legacy_lib.risk_level, RiskLevel::Migrate);
    let pc_only_lib =
        find_d(r"D:\UnityPackageCacheOnly\Library").expect("UnityPackageCacheOnly\\Library hit");
    assert_eq!(pc_only_lib.risk_level, RiskLevel::Migrate);
    let pc_only_id = d_tree
        .find_by_path(r"D:\UnityPackageCacheOnly\Library\PackageCache")
        .unwrap();
    assert_eq!(
        engine
            .classify_node(&d_tree, pc_only_id)
            .expect("direct PackageCache hit on manifest.json project")
            .risk_level,
        RiskLevel::Migrate
    );

    // Assert Unity source/config folders and ALL negative non-Unity/secret paths NEVER match
    for forbidden_fp_path in [
        r"D:\UnityGameModern",
        r"D:\UnityGameModern\Assets",
        r"D:\UnityGameModern\Assets\Scripts\Player.cs",
        r"D:\UnityGameModern\ProjectSettings",
        r"D:\UnityGameModern\ProjectSettings\ProjectVersion.txt",
        r"D:\UnityGameModern\ProjectSettings\ProjectSettings.asset",
        r"D:\UnityGameModern\Packages",
        r"D:\UnityGameModern\Packages\manifest.json",
        r"D:\UnityGameModern\Packages\packages-lock.json",
        r"D:\UnityGameModern\UserSettings",
        r"D:\UnityGameModern\UserSettings\EditorUserSettings.asset",
        r"D:\SteamLibrary",
        r"D:\Steam\Library",
        r"D:\DaVinci\Project Library",
        r"D:\DaVinci\Library",
        r"D:\GenericWebRepo\Library",
        r"D:\FakeUnityProject\Library",
        r"D:\FakeUnityProject\Library\PackageCache",
        r"D:\UnityNoLibraryMarkers\Library",
        r"D:\UnitySecretGit\Library",
        r"D:\UnitySecretSsh\Library",
        r"D:\UnitySecretEnv\Library",
        r"D:\UnitySecretVault\Library",
        r"D:\UnitySecretWallet\Library",
        r"D:\UnityEmptyLibrary\Library",
    ] {
        assert!(
            find_d(forbidden_fp_path).is_none(),
            "classify_tree MUST NEVER classify '{forbidden_fp_path}'"
        );
        let nid = d_tree.find_by_path(forbidden_fp_path).unwrap();
        assert!(
            engine.classify_node(&d_tree, nid).is_none(),
            "classify_node MUST NEVER classify '{forbidden_fp_path}'"
        );
    }

    // --- Part C: C: drive guardrails (Documents\Library, Program Files, OneDrive vs Documents\UnityProjects\MyGame) ---
    let mut c_tb = SyntheticTreeBuilder::new();
    let users = c_tb.add_dir(FRN_ROOT_DIR, "Users");
    let alice = c_tb.add_dir(users, "Alice");
    let docs = c_tb.add_dir(alice, "Documents");

    // Personal Documents\Library and Documents\Library\PackageCache -> MUST NEVER match
    let doc_lib = c_tb.add_dir(docs, "Library");
    c_tb.add_file(doc_lib, "books.pdf", 50 * 1024 * 1024);
    let doc_pc = c_tb.add_dir(doc_lib, "PackageCache");
    c_tb.add_file(doc_pc, "archive.zip", 10 * 1024 * 1024);

    // Genuine Unity project under Documents\UnityProjects\MyGame -> MUST match Library
    let unity_projs = c_tb.add_dir(docs, "UnityProjects");
    let my_game = c_tb.add_dir(unity_projs, "MyGame");
    let mg_a = c_tb.add_dir(my_game, "Assets");
    c_tb.add_file(mg_a, "Hero.cs", 2048);
    let mg_ps = c_tb.add_dir(my_game, "ProjectSettings");
    c_tb.add_file(mg_ps, "ProjectVersion.txt", 64);
    let mg_lib = c_tb.add_dir(my_game, "Library");
    let mg_bee = c_tb.add_dir(mg_lib, "Bee");
    c_tb.add_file(mg_bee, "bee.dag", 45 * 1024 * 1024);

    // Unity-looking directory inside OneDrive sync root -> MUST NEVER match (cloud sync guardrail)
    let od = c_tb.add_dir(alice, "OneDrive");
    let od_game = c_tb.add_dir(od, "UnityGame");
    let od_a = c_tb.add_dir(od_game, "Assets");
    c_tb.add_file(od_a, "Hero.cs", 1024);
    let od_ps = c_tb.add_dir(od_game, "ProjectSettings");
    c_tb.add_file(od_ps, "ProjectVersion.txt", 64);
    let od_lib = c_tb.add_dir(od_game, "Library");
    let od_art = c_tb.add_dir(od_lib, "Artifacts");
    c_tb.add_file(od_art, "blob.bin", 30 * 1024 * 1024);

    // Installed app under Program Files / Program Files (x86)\Steam\Library -> MUST NEVER match
    let pf = c_tb.add_dir(FRN_ROOT_DIR, "Program Files");
    let pf_game = c_tb.add_dir(pf, "InstalledUnitySample");
    let pf_a = c_tb.add_dir(pf_game, "Assets");
    c_tb.add_file(pf_a, "Hero.cs", 1024);
    let pf_ps = c_tb.add_dir(pf_game, "ProjectSettings");
    c_tb.add_file(pf_ps, "ProjectVersion.txt", 64);
    let pf_lib = c_tb.add_dir(pf_game, "Library");
    let pf_art = c_tb.add_dir(pf_lib, "Artifacts");
    c_tb.add_file(pf_art, "blob.bin", 30 * 1024 * 1024);

    let pfx86 = c_tb.add_dir(FRN_ROOT_DIR, "Program Files (x86)");
    let pf_steam = c_tb.add_dir(pfx86, "Steam");
    let pf_steam_lib = c_tb.add_dir(pf_steam, "Library");
    c_tb.add_file(pf_steam_lib, "steam.dat", 50 * 1024 * 1024);

    let c_tree = c_tb.build("C:");
    let c_report = engine.classify_tree(&c_tree);
    let find_c = |path: &str| {
        c_report
            .items
            .iter()
            .find(|i| i.path.eq_ignore_ascii_case(path))
    };

    assert_eq!(
        find_c(r"C:\Users\Alice\Documents\UnityProjects\MyGame\Library")
            .expect("Documents\\UnityProjects\\MyGame\\Library must match")
            .risk_level,
        RiskLevel::Migrate
    );
    for neg_c in [
        r"C:\Users\Alice\Documents\Library",
        r"C:\Users\Alice\Documents\Library\PackageCache",
        r"C:\Users\Alice\Documents\UnityProjects\MyGame\Assets",
        r"C:\Users\Alice\Documents\UnityProjects\MyGame\ProjectSettings",
        r"C:\Users\Alice\OneDrive\UnityGame\Library",
        r"C:\Program Files\InstalledUnitySample\Library",
        r"C:\Program Files (x86)\Steam\Library",
    ] {
        assert!(
            find_c(neg_c).is_none(),
            "classify_tree MUST NEVER classify '{neg_c}'"
        );
        let nid = c_tree.find_by_path(neg_c).unwrap();
        assert!(
            engine.classify_node(&c_tree, nid).is_none(),
            "classify_node MUST NEVER classify '{neg_c}'"
        );
    }
}

#[test]
fn unity_library_adversarial_guardrails_wallet_logs_onnx_vendored_assets_and_reparse() {
    use core_mft::IO_REPARSE_TAG_MOUNT_POINT;

    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let builtin_rules = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\Alice");
    let engine = CompiledRuleEngine::compile(builtin_rules, env).unwrap();

    let mut tb = SyntheticTreeBuilder::new();

    // 1. Directory containing `wallet.dat` + 80 MiB `.log` files MUST NEVER fall through to
    //    `LogsAndCrashDumps` (`RiskLevel::Safe`) — neither standalone nor inside Unity `Library`.
    let wallet_logs = tb.add_dir(FRN_ROOT_DIR, "WalletBackupLogs");
    tb.add_file(wallet_logs, "wallet.dat", 4096);
    tb.add_file(wallet_logs, "daemon.log", 80 * 1024 * 1024);

    let unity_wallet = tb.add_dir(FRN_ROOT_DIR, "UnityWalletLogs");
    let uw_a = tb.add_dir(unity_wallet, "Assets");
    tb.add_file(uw_a, "Main.cs", 1024);
    let uw_ps = tb.add_dir(unity_wallet, "ProjectSettings");
    tb.add_file(uw_ps, "ProjectVersion.txt", 64);
    let uw_lib = tb.add_dir(unity_wallet, "Library");
    let uw_art = tb.add_dir(uw_lib, "Artifacts");
    tb.add_file(uw_art, "cache.bin", 1024 * 1024);
    tb.add_file(uw_lib, "wallet.dat", 4096);
    tb.add_file(uw_lib, "shader_build.log", 80 * 1024 * 1024);

    // 2. Unity ML-Agents / Sentis project whose `Library\Artifacts` holds >70% `.onnx` cached
    //    compiled models MUST classify as Unity `Library` (`NativeMove` ONLY), NEVER as
    //    `AiModelWeights` offering Junction `RuleAction::Migrate { default_subdir: "AIModels" }`.
    let unity_ml = tb.add_dir(FRN_ROOT_DIR, "UnitySentisGame");
    let uml_a = tb.add_dir(unity_ml, "Assets");
    tb.add_file(uml_a, "Agent.cs", 4096);
    let uml_ps = tb.add_dir(unity_ml, "ProjectSettings");
    tb.add_file(uml_ps, "ProjectVersion.txt", 64);
    let uml_lib = tb.add_dir(unity_ml, "Library");
    tb.add_file(uml_lib, "ShaderCache.db", 2 * 1024 * 1024);
    let uml_art = tb.add_dir(uml_lib, "Artifacts");
    tb.add_file(uml_art, "sentis_compiled.onnx", 120 * 1024 * 1024);

    // 3. Vendored sample Unity project nested inside an enclosing Unity project's `Assets/`
    //    source directory MUST NEVER be matched as a rebuildable `Library` or `PackageCache`.
    let outer_u = tb.add_dir(FRN_ROOT_DIR, "OuterUnityGame");
    let outer_assets = tb.add_dir(outer_u, "Assets");
    let outer_ps = tb.add_dir(outer_u, "ProjectSettings");
    tb.add_file(outer_ps, "ProjectVersion.txt", 64);
    let vendored = tb.add_dir(outer_assets, "VendoredSampleProject");
    let vend_a = tb.add_dir(vendored, "Assets");
    tb.add_file(vend_a, "Demo.cs", 1024);
    let vend_ps = tb.add_dir(vendored, "ProjectSettings");
    tb.add_file(vend_ps, "ProjectVersion.txt", 64);
    let vend_lib = tb.add_dir(vendored, "Library");
    let vend_pc = tb.add_dir(vend_lib, "PackageCache");
    tb.add_file(vend_pc, "sample.bin", 20 * 1024 * 1024);

    // 4. Unity 2022/6 `Library` whose only marker is `ShaderCache.db` / `PlayerDataCache` matches,
    //    whereas a `Library` whose only "marker" is a Junction/reparse dir `Artifacts` MUST NOT.
    let u6 = tb.add_dir(FRN_ROOT_DIR, "Unity6Project");
    let u6_a = tb.add_dir(u6, "Assets");
    tb.add_file(u6_a, "Game.cs", 1024);
    let u6_ps = tb.add_dir(u6, "ProjectSettings");
    tb.add_file(u6_ps, "ProjectVersion.txt", 64);
    let u6_lib = tb.add_dir(u6, "Library");
    tb.add_file(u6_lib, "ShaderCache.db", 15 * 1024 * 1024);

    let u_reparse = tb.add_dir(FRN_ROOT_DIR, "UnityReparseMarkerOnly");
    let ur_a = tb.add_dir(u_reparse, "Assets");
    tb.add_file(ur_a, "Game.cs", 1024);
    let ur_ps = tb.add_dir(u_reparse, "ProjectSettings");
    tb.add_file(ur_ps, "ProjectVersion.txt", 64);
    let ur_lib = tb.add_dir(u_reparse, "Library");
    let _ur_junc = tb.add_reparse_dir(ur_lib, "Artifacts", IO_REPARSE_TAG_MOUNT_POINT);
    tb.add_file(ur_lib, "custom_file.bin", 10 * 1024 * 1024);

    let tree = tb.build("D:");
    let report = engine.classify_tree(&tree);
    let find = |p: &str| report.items.iter().find(|i| i.path.eq_ignore_ascii_case(p));

    // 1. Wallet + logs must NEVER classify (especially NEVER as Safe LogsAndCrashDumps!)
    for p in [r"D:\WalletBackupLogs", r"D:\UnityWalletLogs\Library"] {
        assert!(
            find(p).is_none(),
            "directory containing wallet.dat MUST NEVER classify (including LogsAndCrashDumps): {:?}",
            find(p)
        );
        let nid = tree.find_by_path(p).unwrap();
        assert!(engine.classify_node(&tree, nid).is_none());
    }

    // 2. Unity Sentis/ML-Agents Library matches Unity Library (`NativeMove`), NOT `AiModelWeights`
    let ml_hit = find(r"D:\UnitySentisGame\Library").expect("UnitySentisGame\\Library must match");
    assert!(matches!(
        ml_hit.origin,
        MatchOrigin::StructuralFingerprint {
            fingerprint: FingerprintKind::WorkspaceTempAndCaches
        }
    ));
    assert!(
        ml_hit
            .actions
            .iter()
            .all(|a| matches!(a, RuleAction::NativeMove { .. })),
        "Unity Sentis Library must only recommend NativeMove, never Junction Migrate: {:?}",
        ml_hit.actions
    );

    // 3. Vendored Unity sample inside `OuterUnityGame\Assets` must NEVER match
    for p in [
        r"D:\OuterUnityGame\Assets\VendoredSampleProject\Library",
        r"D:\OuterUnityGame\Assets\VendoredSampleProject\Library\PackageCache",
    ] {
        assert!(
            find(p).is_none(),
            "vendored project inside Assets\\ must NEVER classify: {p}"
        );
        let nid = tree.find_by_path(p).unwrap();
        assert!(engine.classify_node(&tree, nid).is_none());
    }

    // 4. Unity 6 `ShaderCache.db` marker matches; reparse-only marker does NOT
    let u6_hit = find(r"D:\Unity6Project\Library").expect("Unity6Project\\Library must match");
    assert_eq!(u6_hit.risk_level, RiskLevel::Migrate);
    assert!(u6_hit
        .fingerprint_evidence
        .as_ref()
        .unwrap()
        .matched_markers
        .iter()
        .any(|m| m == "Library/ShaderCache.db"));

    assert!(find(r"D:\UnityReparseMarkerOnly\Library").is_none());
    let ur_id = tree
        .find_by_path(r"D:\UnityReparseMarkerOnly\Library")
        .unwrap();
    assert!(engine.classify_node(&tree, ur_id).is_none());
}

#[test]
fn codex_r1_forbidden_ancestor_blocks_env_redirected_yaml_and_wallet_blocks_chromium() {
    let builtin_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let mut rule_set = load_rules_from_dir(&builtin_dir, RuleSource::Builtin).unwrap();

    // Also inject a user custom `Safe` rule attempting to target a subdirectory inside `.ssh`
    // and `%APPDATA%\Bitwarden` — Forbidden YAML ancestors MUST defeat both env-redirected
    // built-in Safe rules AND user-defined rules.
    let user_yaml = r#"
rules:
  - id: user-ssh-subcache
    name: User SSH Subcache
    category: dev
    risk_level: safe
    match:
      paths:
        - "%USERPROFILE%\\.ssh\\custom_cache"
        - "%APPDATA%\\Bitwarden\\custom_cache"
    explain:
      summary: "Synthetic test rule targeting subdir under forbidden ancestors"
      impact: "Must be blocked by forbidden ancestor guardrail"
    actions:
      - type: quarantine
        label: "Quarantine"
"#;
    let user_rules = core_rules::parse_rules_yaml(user_yaml, RuleSource::User, None).unwrap();
    rule_set.merge_overrides(core_rules::RuleSet::from_loaded(user_rules).unwrap());

    let env = EnvContext::from_user_profile(r"C:\Users\Alice")
        .with_var(
            "HF_XET_CACHE",
            r"C:\Users\Alice\AppData\Roaming\Bitcoin\cache",
        )
        .with_var(
            "CARGO_HOME",
            r"C:\Users\Alice\AppData\Roaming\Bitwarden\cargo",
        );
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    // 1. Direct `match_path` must suppress Safe/Migrate/User rules inside Forbidden YAML ancestors
    //    while preserving built-in non-destructive `win-driverstore` (`pnputil` Command) under `win-system32`.
    assert!(
        engine
            .match_path(r"C:\Users\Alice\AppData\Roaming\Bitcoin\cache")
            .is_none(),
        "HF_XET_CACHE redirected inside Forbidden Bitcoin root must NEVER match"
    );
    assert!(
        engine
            .match_path(r"C:\Users\Alice\AppData\Roaming\Bitwarden\cargo\registry\cache")
            .is_none(),
        "CARGO_HOME redirected inside Forbidden Bitwarden root must NEVER match"
    );
    assert!(
        engine
            .match_path(r"C:\Users\Alice\.ssh\custom_cache")
            .is_none(),
        "User rule under Forbidden .ssh root must NEVER match"
    );
    assert!(
        engine
            .match_path(r"C:\Users\Alice\AppData\Roaming\Bitwarden\custom_cache")
            .is_none(),
        "User rule under Forbidden Bitwarden root must NEVER match"
    );
    let drv = engine
        .match_path(r"C:\Windows\System32\DriverStore\FileRepository")
        .expect("builtin Command rule win-driverstore under win-system32 must still match");
    assert_eq!(drv.rule_id, "win-driverstore");
    assert_eq!(drv.risk_level, RiskLevel::Command);

    // 2. `classify_tree` and `classify_node` must agree across full-volume trees AND subtree walks.
    let mut tb = SyntheticTreeBuilder::new();
    let users = tb.add_dir(FRN_ROOT_DIR, "Users");
    let alice = tb.add_dir(users, "Alice");
    let appdata = tb.add_dir(alice, "AppData");
    let roaming = tb.add_dir(appdata, "Roaming");
    let bitcoin = tb.add_dir(roaming, "Bitcoin");
    let btc_cache = tb.add_dir(bitcoin, "cache");
    tb.add_file(btc_cache, "chunk.bin", 8 * 1024 * 1024);
    let bitwarden = tb.add_dir(roaming, "Bitwarden");
    let bw_custom = tb.add_dir(bitwarden, "custom_cache");
    tb.add_file(bw_custom, "x.bin", 4 * 1024 * 1024);
    let ssh = tb.add_dir(alice, ".ssh");
    let ssh_custom = tb.add_dir(ssh, "custom_cache");
    tb.add_file(ssh_custom, "y.bin", 4 * 1024 * 1024);
    let windows = tb.add_dir(FRN_ROOT_DIR, "Windows");
    let sys32 = tb.add_dir(windows, "System32");
    let drv_store = tb.add_dir(sys32, "DriverStore");
    let file_repo = tb.add_dir(drv_store, "FileRepository");
    tb.add_file(file_repo, "nv.inf", 4 * 1024 * 1024);
    let full_tree = tb.build("C:");

    let cls = engine.classify_tree(&full_tree);
    for forbidden_descendant in [
        r"C:\Users\Alice\AppData\Roaming\Bitcoin\cache",
        r"C:\Users\Alice\AppData\Roaming\Bitwarden\custom_cache",
        r"C:\Users\Alice\.ssh\custom_cache",
    ] {
        assert!(
            !cls.items
                .iter()
                .any(|i| i.path.eq_ignore_ascii_case(forbidden_descendant)),
            "classify_tree must NEVER emit descendant under Forbidden ancestor: '{forbidden_descendant}'"
        );
        let nid = full_tree.find_by_path(forbidden_descendant).unwrap();
        assert!(
            engine.classify_node(&full_tree, nid).is_none(),
            "classify_node must NEVER emit descendant under Forbidden ancestor: '{forbidden_descendant}'"
        );
    }
    assert!(cls.items.iter().any(|i| i
        .path
        .eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Roaming\Bitcoin")
        && i.risk_level == RiskLevel::Forbidden));
    assert!(cls.items.iter().any(|i| i
        .path
        .eq_ignore_ascii_case(r"C:\Windows\System32\DriverStore\FileRepository")
        && i.risk_level == RiskLevel::Command));

    // Also verify `--walk-dir`-style subtree whose root is already inside `%APPDATA%\Bitcoin\cache`.
    let mut sub_tb = SyntheticTreeBuilder::new();
    let sub_gpu = sub_tb.add_dir(FRN_ROOT_DIR, "GPUCache");
    let sub_code = sub_tb.add_dir(FRN_ROOT_DIR, "Code Cache");
    sub_tb.add_file(sub_gpu, "g.bin", 4 * 1024 * 1024);
    sub_tb.add_file(sub_code, "c.bin", 4 * 1024 * 1024);
    let sub_tree = sub_tb.build(r"C:\Users\Alice\AppData\Roaming\Bitcoin\cache");
    let sub_cls = engine.classify_tree(&sub_tree);
    assert!(
        sub_cls.items.is_empty(),
        "walk-dir rooted inside Forbidden Bitcoin ancestor must produce 0 classifications, got {:?}",
        sub_cls.items
    );

    // 3. P1 #2: Chromium cache container AND inner cache subdir containing `wallet.dat`,
    //    `id_ed25519`, or `.kdbx` must NEVER be classified as Safe / Quarantine.
    let mut cb = SyntheticTreeBuilder::new();
    let sandbox = cb.add_dir(FRN_ROOT_DIR, "Sandbox");

    let app = cb.add_dir(sandbox, "App");
    let app_cache = cb.add_dir(app, "Cache");
    let app_cache_data = cb.add_dir(app_cache, "Cache_Data");
    cb.add_file(app_cache_data, "wallet.dat", 64 * 1024);
    cb.add_file(app_cache_data, "data_0", 4 * 1024 * 1024);
    let app_code = cb.add_dir(app, "Code Cache");
    cb.add_file(app_code, "js_0", 2 * 1024 * 1024);
    let app_gpu = cb.add_dir(app, "GPUCache");
    cb.add_file(app_gpu, "shader_0", 2 * 1024 * 1024);
    let app_dawn = cb.add_dir(app, "DawnCache");
    cb.add_file(app_dawn, "dawn_0", 2 * 1024 * 1024);

    let vault_app = cb.add_dir(sandbox, "VaultApp");
    let va_gpu = cb.add_dir(vault_app, "GPUCache");
    cb.add_file(va_gpu, "personal.kdbx", 32 * 1024);
    let va_code = cb.add_dir(vault_app, "Code Cache");
    cb.add_file(va_code, "id_ed25519", 4 * 1024);

    let ctree = cb.build("D:");
    let ccls = engine.classify_tree(&ctree);
    for protected_chromium_path in [
        r"D:\Sandbox\App",
        r"D:\Sandbox\App\Cache",
        r"D:\Sandbox\App\Cache\Cache_Data",
        r"D:\Sandbox\VaultApp",
        r"D:\Sandbox\VaultApp\GPUCache",
        r"D:\Sandbox\VaultApp\Code Cache",
    ] {
        assert!(
            !ccls
                .items
                .iter()
                .any(|i| i.path.eq_ignore_ascii_case(protected_chromium_path)),
            "Chromium dir/container containing wallet/key/vault must NEVER match Safe in classify_tree: '{protected_chromium_path}'"
        );
        let nid = ctree.find_by_path(protected_chromium_path).unwrap();
        assert!(
            engine.classify_node(&ctree, nid).is_none(),
            "Chromium dir/container containing wallet/key/vault must NEVER match Safe in classify_node: '{protected_chromium_path}'"
        );
    }

    // 4. Codex R2 #1: Drive-root Forbidden rule (`D:\`) must also block descendant Safe rules
    //    in `match_path`, `classify_node`, full `D:` tree, AND subtree walks (`D:\Projects`).
    let drive_forbid_yaml = r#"
rules:
  - id: user-drive-d-forbidden
    name: Protect entire D drive
    category: dev
    risk_level: forbidden
    match:
      paths:
        - 'D:\'
    explain:
      summary: "Entire D: drive marked read-only forbidden"
      impact: "No descendant may become Safe/Quarantine"
    actions: []
  - id: user-drive-d-subcache
    name: Subcache under D
    category: dev
    risk_level: safe
    match:
      paths:
        - 'D:\Projects\Cache'
    explain:
      summary: "Attempted Safe cache under forbidden drive root"
      impact: "Must be suppressed"
    actions:
      - type: quarantine
        label: "Quarantine"
"#;
    let drive_rules = core_rules::RuleSet::from_loaded(
        core_rules::parse_rules_yaml(drive_forbid_yaml, RuleSource::User, None).unwrap(),
    )
    .unwrap();
    let drive_engine = CompiledRuleEngine::compile(
        drive_rules,
        EnvContext::from_user_profile(r"C:\Users\Alice"),
    )
    .unwrap();
    assert!(
        drive_engine.match_path(r"D:\Projects\Cache").is_none(),
        "drive-root Forbidden D:\\ must block D:\\Projects\\Cache in match_path"
    );
    let mut dtb = SyntheticTreeBuilder::new();
    let d_proj = dtb.add_dir(FRN_ROOT_DIR, "Projects");
    let d_cache = dtb.add_dir(d_proj, "Cache");
    dtb.add_file(d_cache, "a.bin", 4 * 1024 * 1024);
    let d_tree = dtb.build("D:");
    let d_cls = drive_engine.classify_tree(&d_tree);
    assert!(
        !d_cls
            .items
            .iter()
            .any(|i| i.path.eq_ignore_ascii_case(r"D:\Projects\Cache")),
        "drive-root Forbidden D:\\ must block D:\\Projects\\Cache in classify_tree"
    );
    let d_cache_id = d_tree.find_by_path(r"D:\Projects\Cache").unwrap();
    assert!(
        drive_engine.classify_node(&d_tree, d_cache_id).is_none(),
        "drive-root Forbidden D:\\ must block D:\\Projects\\Cache in classify_node"
    );
    let mut sub_dtb = SyntheticTreeBuilder::new();
    let sub_d_cache = sub_dtb.add_dir(FRN_ROOT_DIR, "Cache");
    sub_dtb.add_file(sub_d_cache, "a.bin", 4 * 1024 * 1024);
    let sub_d_tree = sub_dtb.build(r"D:\Projects");
    assert!(
        drive_engine.classify_tree(&sub_d_tree).items.is_empty(),
        "walk-dir rooted at D:\\Projects under Forbidden D:\\ must produce 0 matches"
    );

    // 5. Codex R2 #2: `.worktrees` containing `.env.example` / `.env` must STILL be recognized as
    //    Migrate + NativeMove advisory (not suppressed by Safe-only hard sensitive markers),
    //    while Safe `.gocache` containing `.env.example` remains blocked.
    let mut wtb = SyntheticTreeBuilder::new();
    let repo_wt = wtb.add_dir(FRN_ROOT_DIR, "repo.worktrees");
    let feat = wtb.add_dir(repo_wt, "feature-a");
    wtb.add_file(feat, ".env.example", 2 * 1024);
    wtb.add_file(feat, "build.bin", 8 * 1024 * 1024);
    let repo = wtb.add_dir(FRN_ROOT_DIR, "go-repo");
    wtb.add_file(repo, "go.mod", 512);
    let gocache = wtb.add_dir(repo, ".gocache");
    wtb.add_file(gocache, ".env.example", 1024);
    wtb.add_file(gocache, "obj.a", 4 * 1024 * 1024);
    let wtree = wtb.build("D:");
    let wcls = engine.classify_tree(&wtree);
    let wt_hit = wcls
        .items
        .iter()
        .find(|i| i.path.eq_ignore_ascii_case(r"D:\repo.worktrees"))
        .expect("D:\\repo.worktrees with .env.example must still match non-Safe Migrate advisory");
    assert_eq!(wt_hit.risk_level, RiskLevel::Migrate);
    assert!(!wt_hit.actions.iter().any(|a| matches!(
        a,
        RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
    )));
    assert!(
        !wcls
            .items
            .iter()
            .any(|i| i.path.eq_ignore_ascii_case(r"D:\go-repo\.gocache")),
        "Safe .gocache containing .env.example must remain strictly blocked"
    );
}
