use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use core_rules::{
    is_safe_relative_subdir, is_valid_env_var_name, load_rules_from_dir, validate_rule,
    CompiledRuleEngine, EnvContext, PathExpansionOutcome, ProtectedBlacklist, ProtectedPathKind,
    RiskLevel, RuleAction, RuleCategory, RuleDefinition, RuleExplain, RuleMatchSpec, RuleSource,
    StructuralContainerKind,
};

/// Controlled `CommandTemplate` whitelist identifiers authorized for built-in V1 rules.
/// Keeps `rules/*.yaml` strictly synchronized with P3.4 `core-actions::CommandTemplate`.
const KNOWN_COMMAND_TEMPLATE_IDS: &[&str] = &[
    // Package managers & developer build caches
    "uv_cache_prune",
    "pip_cache_purge",
    "conda_clean_all",
    "npm_cache_clean",
    "pnpm_store_prune",
    "yarn_cache_clean",
    "nuget_locals_clear",
    "go_clean_modcache",
    // Virtual disks & container runtimes
    "compact_vhdx",
    "wsl_manage_move",
    "docker_builder_prune",
    // Native Windows system maintenance APIs / tools
    "dism_start_component_cleanup",
    "powercfg_hibernate_off",
    "vssadmin_resize_shadowstorage",
    "pnputil_delete_old_drivers",
    "windows_update_cache_clean",
    "windows_delivery_optimization_clean",
    "windows_search_rebuild",
    "empty_recycle_bin",
];

fn builtin_rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
}

fn env_with_all_optional_vars(profile: &str) -> EnvContext {
    EnvContext::from_user_profile(profile)
        .with_var("UV_CACHE_DIR", r"D:\DevCache\uv")
        .with_var("OLLAMA_MODELS", r"D:\AIModels\Ollama")
        .with_var("HF_HOME", r"D:\AIModels\HuggingFace")
        .with_var("HUGGINGFACE_HUB_CACHE", r"D:\AIModels\HuggingFace\hub")
        .with_var("MODELSCOPE_CACHE", r"D:\AIModels\ModelScope")
        .with_var("TORCH_HOME", r"D:\AIModels\Torch")
        .with_var("TRITON_CACHE_DIR", r"D:\DevCache\triton")
        .with_var("PIP_CACHE_DIR", r"D:\DevCache\pip")
        .with_var("CONDA_PKGS_DIRS", r"D:\DevCache\conda-pkgs")
        .with_var("CONDA_ENVS_DIRS", r"D:\DevTools\conda-envs")
        .with_var("UV_PYTHON_INSTALL_DIR", r"D:\DevTools\uv-python")
        .with_var("UE-LocalDataCachePath", r"D:\DevCache\UnrealDDC")
        .with_var("NPM_CONFIG_CACHE", r"D:\DevCache\npm-cache")
        .with_var("PNPM_HOME", r"D:\DevCache\pnpm")
        .with_var("CARGO_HOME", r"D:\DevCache\cargo")
        .with_var("RUSTUP_HOME", r"D:\DevCache\rustup")
        .with_var("GRADLE_USER_HOME", r"D:\DevCache\gradle")
        .with_var("NUGET_PACKAGES", r"D:\DevCache\nuget")
        .with_var("GOMODCACHE", r"D:\DevCache\go-mod")
        .with_var("GOCACHE", r"D:\DevCache\go-build")
        .with_var("PLAYWRIGHT_BROWSERS_PATH", r"D:\DevCache\ms-playwright")
        .with_var("PUPPETEER_CACHE_DIR", r"D:\DevCache\puppeteer")
        .with_var("CYPRESS_CACHE_FOLDER", r"D:\DevCache\cypress")
        .with_var("PUB_CACHE", r"D:\DevCache\pub-cache")
        .with_var("BUN_INSTALL_CACHE_DIR", r"D:\DevCache\bun")
        .with_var("RATTLER_CACHE_DIR", r"D:\DevCache\rattler")
        .with_var("PIXI_CACHE_DIR", r"D:\DevCache\pixi")
        .with_var("SCCACHE_DIR", r"D:\DevCache\sccache")
        .with_var("CCACHE_DIR", r"D:\DevCache\ccache")
        .with_var("DENO_DIR", r"D:\DevCache\deno")
        .with_var("ZIG_GLOBAL_CACHE_DIR", r"D:\DevCache\zig")
        .with_var("HF_DATASETS_CACHE", r"D:\AIModels\HuggingFaceDatasets")
        .with_var("HF_XET_CACHE", r"D:\DevCache\hf-xet")
        .with_var("LLAMA_CACHE", r"D:\AIModels\LlamaCpp")
        .with_var("VLLM_CACHE_ROOT", r"D:\DevCache\vllm")
        .with_var("FLASHINFER_WORKSPACE_BASE", r"D:\DevCache\flashinfer")
        .with_var("WANDB_CACHE_DIR", r"D:\DevCache\wandb")
        .with_var("KERAS_HOME", r"D:\AIModels\Keras")
        .with_var("GOLANGCI_LINT_CACHE", r"D:\DevCache\golangci-lint")
        .with_var("COURSIER_CACHE", r"D:\DevCache\coursier")
        .with_var("MAMBA_ROOT_PREFIX", r"D:\DevTools\mamba")
        .with_var("RUFF_CACHE_DIR", r"D:\DevCache\ruff")
        .with_var("PRE_COMMIT_HOME", r"D:\DevCache\pre-commit")
        .with_var("COREPACK_HOME", r"D:\DevCache\corepack")
        .with_var("TURBO_CACHE_DIR", r"D:\DevCache\turbo")
        .with_var("SE_CACHE_PATH", r"D:\DevCache\selenium")
        .with_var("CONAN_HOME", r"D:\DevCache\conan2")
        .with_var("TF_PLUGIN_CACHE_DIR", r"D:\DevCache\terraform-plugins")
        .with_var("HELM_CACHE_HOME", r"D:\DevCache\helm")
        .with_var("COMPOSER_CACHE_DIR", r"D:\DevCache\composer")
        .with_var("ANDROID_AVD_HOME", r"D:\DevTools\Android\avd")
        .with_var("ANDROID_HOME", r"D:\DevTools\Android\Sdk")
        .with_var("VCPKG_DEFAULT_BINARY_CACHE", r"D:\DevCache\vcpkg")
        .with_var("SCOOP", r"D:\Scoop")
        .with_var("SCOOP_GLOBAL", r"D:\ScoopGlobal")
        .with_var("ONEDRIVECONSUMER", format!(r"{profile}\OneDrive"))
        .with_var("ONEDRIVECOMMERCIAL", format!(r"{profile}\OneDrive - Work"))
}

#[test]
fn builtin_rules_load_validate_and_meet_v1_coverage_quota() {
    let dir = builtin_rules_dir();
    assert!(
        dir.is_dir(),
        "builtin rules directory must exist at {}",
        dir.display()
    );

    let rule_set = load_rules_from_dir(&dir, RuleSource::Builtin)
        .expect("all builtin YAML rules under rules/ must parse with unique IDs");

    // V1.2 Spec 04 §7: E1.3 P1 batch raises builtin rules baseline to >= 135 across 7 YAML files.
    assert!(
        rule_set.len() >= 135,
        "expected >= 135 builtin rules after E1.3 P1 batch, got {}",
        rule_set.len()
    );

    let mut by_category: BTreeMap<RuleCategory, usize> = BTreeMap::new();
    let mut ai_prefix_count = 0usize;
    let mut dev_prefix_count = 0usize;
    let mut office_prefix_count = 0usize;
    let mut social_prefix_count = 0usize;
    let mut ent_prefix_count = 0usize;
    let mut win_prefix_count = 0usize;
    let mut browser_prefix_count = 0usize;

    for loaded in rule_set.rules() {
        let def = &loaded.definition;
        assert_eq!(loaded.source, RuleSource::Builtin);
        assert!(loaded.origin.is_some());
        *by_category.entry(def.category).or_default() += 1;

        if def.id.starts_with("ai-") {
            assert_eq!(
                def.category,
                RuleCategory::Ai,
                "rule '{}' must be in category ai",
                def.id
            );
            ai_prefix_count += 1;
        } else if def.id.starts_with("dev-") {
            assert_eq!(
                def.category,
                RuleCategory::Dev,
                "rule '{}' must be in category dev",
                def.id
            );
            dev_prefix_count += 1;
        } else if def.id.starts_with("office-") {
            assert_eq!(
                def.category,
                RuleCategory::Office,
                "rule '{}' must be in category office",
                def.id
            );
            office_prefix_count += 1;
        } else if def.id.starts_with("im-") || def.id.starts_with("social-") {
            assert_eq!(
                def.category,
                RuleCategory::Social,
                "rule '{}' must be in category social",
                def.id
            );
            social_prefix_count += 1;
        } else if def.id.starts_with("ent-") {
            assert_eq!(
                def.category,
                RuleCategory::Entertainment,
                "rule '{}' must be in category entertainment",
                def.id
            );
            ent_prefix_count += 1;
        } else if def.id.starts_with("win-") {
            assert_eq!(
                def.category,
                RuleCategory::System,
                "rule '{}' must be in category system",
                def.id
            );
            win_prefix_count += 1;
        } else if def.id.starts_with("browser-") {
            assert_eq!(
                def.category,
                RuleCategory::Browser,
                "rule '{}' must be in category browser",
                def.id
            );
            browser_prefix_count += 1;
        } else {
            panic!("unexpected rule id prefix in builtin rule '{}'", def.id);
        }
    }

    assert!(
        ai_prefix_count >= 29,
        "expected >= 29 ai-* rules, got {ai_prefix_count}"
    );
    assert!(
        dev_prefix_count >= 33,
        "expected >= 33 dev-* rules, got {dev_prefix_count}"
    );
    assert!(
        office_prefix_count >= 14,
        "expected >= 14 office-* rules, got {office_prefix_count}"
    );
    assert!(
        social_prefix_count >= 19,
        "expected >= 19 im-*/social-* rules, got {social_prefix_count}"
    );
    assert!(
        ent_prefix_count >= 16,
        "expected >= 16 ent-* rules, got {ent_prefix_count}"
    );
    assert!(
        win_prefix_count >= 19,
        "expected >= 19 win-* rules, got {win_prefix_count}"
    );
    assert!(
        browser_prefix_count >= 10,
        "expected >= 10 browser-* rules, got {browser_prefix_count}"
    );
    assert!(by_category.get(&RuleCategory::Ai).copied().unwrap_or(0) >= 29);
    assert!(by_category.get(&RuleCategory::Dev).copied().unwrap_or(0) >= 33);
    assert!(by_category.get(&RuleCategory::Office).copied().unwrap_or(0) >= 14);
    assert!(by_category.get(&RuleCategory::Social).copied().unwrap_or(0) >= 19);
    assert!(
        by_category
            .get(&RuleCategory::Entertainment)
            .copied()
            .unwrap_or(0)
            >= 16
    );
    assert!(by_category.get(&RuleCategory::System).copied().unwrap_or(0) >= 19);
    assert!(
        by_category
            .get(&RuleCategory::Browser)
            .copied()
            .unwrap_or(0)
            >= 10
    );

    // Every headline target explicitly named in Spec 02 §1.2 and Spec 04 §4.1–§4.2 (E1.2 & E1.3) must be present.
    let required_ids = [
        // AI tools & model runtimes
        "ai-uv-cache",
        "ai-cursor-cache",
        "ai-vscode-cache",
        "ai-windsurf-cache",
        "ai-trae-cache",
        "ai-trae-extensions",
        "ai-windsurf-extensions",
        "ai-ide-workspace-storage",
        "ai-claude-desktop-cache",
        "ai-antigravity-cache",
        "ai-codex-logs",
        "ai-ollama-models",
        "ai-lmstudio-models",
        "ai-huggingface-hub",
        "ai-torch-cache",
        "ai-triton-inductor-cache",
        "ai-desktop-chat-caches",
        "ai-jan-models",
        "ai-sd-forge-models",
        "ai-cuda-nv-cache",
        "ai-comfyui-models",
        "ai-anythingllm-storage",
        // Dev package managers & containers
        "dev-pip-cache",
        "dev-conda-pkgs",
        "dev-conda-envs",
        "dev-uv-python",
        "dev-vs-cache",
        "dev-package-cache",
        "dev-unreal-ddc",
        "dev-unity-cache",
        "dev-unity-assets",
        "dev-vm-images",
        "dev-podman-machine",
        "dev-e2e-browser-caches",
        "dev-flutter-pub-cache",
        "dev-npm-cache",
        "dev-pnpm-store",
        "dev-yarn-cache",
        "dev-cargo-registry-cache",
        "dev-rustup-downloads",
        "dev-gradle-cache",
        "dev-maven-repo",
        "dev-nuget-packages",
        "dev-go-mod-cache",
        "dev-playwright-browsers",
        "dev-docker-vhdx",
        "dev-wsl-vhdx",
        "dev-jetbrains-caches",
        // Windows system & hardware heavyweights
        "win-winsxs",
        "win-system32",
        "win-syswow64",
        "win-windowsapps",
        "win-system-volume-info",
        "win-recycle-bin",
        "win-onedrive-root",
        "win-installer-cache",
        "win-windows-old",
        "win-hiberfil",
        "win-pagefile",
        "win-driverstore",
        "win-search-edb",
        "win-software-distribution",
        "win-crash-dumps",
        "win-temp-dirs",
        // Social / IM
        "im-wechat-cache",
        "im-wechat-files",
        "im-qq-cache",
        "im-qq-data",
        "im-dingtalk-cache",
        "im-feishu-cache",
        "social-telegram-cache",
        "social-telegram-data",
        "social-discord-cache",
        "social-tencent-meeting-cache",
        "social-tencent-meeting-recordings",
        "social-zoom-cache",
        "social-zoom-recordings",
        "social-slack-cache",
        "social-teams-cache",
        "social-feishu-data",
        // Office & cloud drives
        "office-wps-cache",
        "office-wps-backup",
        "office-outlook-mail",
        "office-thunderbird-cache",
        "office-thunderbird-mail",
        "office-foxmail-data",
        "office-baidunetdisk-cache",
        "office-baidunetdisk-data",
        "office-aliyundrive-cache",
        "office-quarkclouddrive-cache",
        "office-cloud-sync-roots",
        "office-notion-cache",
        "office-yuque-cache",
        "office-msoffice-cache",
        "office-msoffice-upload-cache",
        // Entertainment & creative tools
        "ent-adobe-media-cache",
        "ent-jianying-cache",
        "ent-jianying-projects",
        "ent-steam-cache",
        "ent-steam-library",
        "ent-epic-cache",
        "ent-battlenet-cache",
        "ent-wegame-cache",
        "ent-hoyoplay-cache",
        "ent-netease-music-cache",
        "ent-qqmusic-cache",
        "ent-spotify-cache",
        "ent-bilibili-cache",
        "ent-bilibili-downloads",
        "ent-obs-logs",
        "ent-android-emulators",
        // Browsers
        "browser-chrome-cache",
        "browser-edge-cache",
        "browser-firefox-cache",
        "browser-qqbrowser-cache",
        "browser-360-cache",
        "browser-quark-cache",
        "browser-sogou-cache",
    ];
    for id in required_ids {
        assert!(
            rule_set.get(id).is_some(),
            "Spec 02 §1.2 required builtin rule '{id}' is missing"
        );
    }
}

#[test]
fn builtin_rules_satisfy_strict_schema_whitelist_and_safety_semantics() {
    let rule_set =
        load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).expect("load builtin rules");
    let whitelist: BTreeSet<&str> = KNOWN_COMMAND_TEMPLATE_IDS.iter().copied().collect();

    for loaded in rule_set.rules() {
        let def = &loaded.definition;
        validate_rule(def, loaded.origin.as_ref())
            .unwrap_or_else(|e| panic!("rule '{}' failed schema validation: {e}", def.id));

        for field in [&def.name, &def.explain.summary, &def.explain.impact] {
            let upper = field.to_ascii_uppercase();
            assert!(
                !upper.contains("TODO") && !upper.contains("FIXME") && !upper.contains("TBD"),
                "rule '{}' contains placeholder text in '{field}'",
                def.id
            );
        }

        // Verify all action parameters & template_id whitelist membership.
        for action in &def.actions {
            match action {
                RuleAction::Command { template_id, .. } => {
                    assert!(
                        whitelist.contains(template_id.as_str()),
                        "rule '{}' references unregistered command template_id '{}'",
                        def.id,
                        template_id
                    );
                }
                RuleAction::NativeMove { template_id, .. } => {
                    if let Some(tid) = template_id {
                        assert!(
                            whitelist.contains(tid.as_str()),
                            "rule '{}' references unregistered native_move template_id '{}'",
                            def.id,
                            tid
                        );
                    }
                }
                RuleAction::EnvRedirect {
                    env_var,
                    default_subdir,
                    ..
                } => {
                    assert!(is_valid_env_var_name(env_var));
                    assert!(is_safe_relative_subdir(default_subdir));
                }
                RuleAction::Migrate { default_subdir, .. } => {
                    if let Some(sub) = default_subdir {
                        assert!(is_safe_relative_subdir(sub));
                    }
                }
                RuleAction::Quarantine { .. } => {}
            }
        }

        // Safe (🟢) rules must always offer a Quarantine action (command-only stores belong in Command).
        if def.risk_level == RiskLevel::Safe {
            assert!(
                def.actions
                    .iter()
                    .any(|a| matches!(a, RuleAction::Quarantine { .. })),
                "safe rule '{}' must include a Quarantine action to stay aligned with 🟢 batch cleanup",
                def.id
            );
        }

        // Forbidden rules must never suggest Quarantine or Migrate.
        if def.risk_level == RiskLevel::Forbidden {
            assert!(
                !def.actions.iter().any(|a| matches!(
                    a,
                    RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
                )),
                "forbidden rule '{}' must never declare Quarantine or Migrate",
                def.id
            );
        }
    }

    // AI model weights and knowledge bases must NEVER be marked Safe or suggest Quarantine.
    let model_asset_rules = [
        "ai-ollama-models",
        "ai-lmstudio-models",
        "ai-huggingface-hub",
        "ai-modelscope-cache",
        "ai-torch-cache",
        "ai-comfyui-models",
        "ai-anythingllm-storage",
        "ai-whisper-onnx-cache",
        "ai-jan-models",
        "ai-sd-forge-models",
    ];
    for id in model_asset_rules {
        let def = &rule_set.get(id).unwrap().definition;
        assert_eq!(
            def.risk_level,
            RiskLevel::Migrate,
            "AI model/asset rule '{id}' must be RiskLevel::Migrate"
        );
        assert!(
            !def.actions
                .iter()
                .any(|a| matches!(a, RuleAction::Quarantine { .. })),
            "AI model/asset rule '{id}' must never suggest Quarantine"
        );
    }

    // Primary IM user data roots must NEVER be marked Safe or suggest Quarantine, and must lead
    // with NativeMove guidance before Junction fallback.
    let im_data_rules = [
        "im-wechat-files",
        "im-wecom-data",
        "im-qq-data",
        "im-dingtalk-files",
    ];
    for id in im_data_rules {
        let def = &rule_set.get(id).unwrap().definition;
        assert_eq!(def.risk_level, RiskLevel::Migrate);
        assert!(
            !def.actions
                .iter()
                .any(|a| matches!(a, RuleAction::Quarantine { .. })),
            "IM data root rule '{id}' must never suggest Quarantine"
        );
        assert!(
            matches!(def.actions.first(), Some(RuleAction::NativeMove { .. })),
            "IM data root rule '{id}' must prioritize NativeMove as its first action"
        );
    }

    // WSL2 / Docker / Podman virtual disk rules must use `compact_vhdx` and never declare Quarantine/Migrate.
    for id in ["dev-docker-vhdx", "dev-wsl-vhdx", "dev-podman-machine"] {
        let def = &rule_set.get(id).unwrap().definition;
        assert_eq!(def.risk_level, RiskLevel::Command);
        assert!(def.actions.iter().any(|a| matches!(
            a,
            RuleAction::Command { template_id, .. } if template_id == "compact_vhdx"
        )));
        assert!(!def.actions.iter().any(|a| matches!(
            a,
            RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
        )));
    }

    // E1.2 & E1.3 non-destructive data/workspace/extension/project/recording/VM rules must be Migrate (🟠) and NEVER Quarantine.
    let e1_migrate_only_rules = [
        "ai-trae-extensions",
        "ai-windsurf-extensions",
        "ai-ide-workspace-storage",
        "dev-conda-envs",
        "dev-uv-python",
        "dev-unreal-ddc",
        "dev-unity-assets",
        "dev-vm-images",
        "office-outlook-mail",
        "office-thunderbird-mail",
        "office-foxmail-data",
        "office-baidunetdisk-data",
        "office-wps-backup",
        "social-telegram-data",
        "social-tencent-meeting-recordings",
        "social-zoom-recordings",
        "social-feishu-data",
        "ent-jianying-projects",
        "ent-steam-library",
        "ent-bilibili-downloads",
        "ent-android-emulators",
    ];
    for id in e1_migrate_only_rules {
        let def = &rule_set.get(id).unwrap().definition;
        assert_eq!(
            def.risk_level,
            RiskLevel::Migrate,
            "E1.2/E1.3 data/workspace rule '{id}' must be RiskLevel::Migrate"
        );
        assert!(
            !def.actions
                .iter()
                .any(|a| matches!(a, RuleAction::Quarantine { .. })),
            "E1.2/E1.3 data/workspace rule '{id}' must never suggest Quarantine"
        );
    }

    // Outlook .ost/.pst, VM disk images, and Android emulators must never offer direct Junction (Migrate) — only NativeMove guidance.
    for id in [
        "office-outlook-mail",
        "dev-vm-images",
        "ent-android-emulators",
    ] {
        let rule = &rule_set.get(id).unwrap().definition;
        assert!(
            !rule.actions.iter().any(|a| matches!(
                a,
                RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
            )),
            "{id} must never declare Quarantine or Junction Migrate"
        );
        assert!(matches!(
            rule.actions.first(),
            Some(RuleAction::NativeMove { .. })
        ));
    }

    // E1.2 Forbidden (🔴) high-risk rules: Package Cache, Cloud Sync Roots, C:\Windows\Installer.
    for id in [
        "dev-package-cache",
        "office-cloud-sync-roots",
        "win-installer-cache",
    ] {
        let def = &rule_set.get(id).unwrap().definition;
        assert_eq!(
            def.risk_level,
            RiskLevel::Forbidden,
            "rule '{id}' must be RiskLevel::Forbidden"
        );
        assert!(
            !def.actions.iter().any(|a| matches!(
                a,
                RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
            )),
            "forbidden rule '{id}' must never declare Quarantine or Migrate"
        );
    }
    assert!(
        rule_set
            .get("win-installer-cache")
            .unwrap()
            .definition
            .actions
            .is_empty(),
        "win-installer-cache must declare actions: []"
    );

    // E1.2 C:\Windows.old: Command (🟡) with official NativeMove guidance only (no Quarantine/Migrate).
    let win_old = &rule_set.get("win-windows-old").unwrap().definition;
    assert_eq!(win_old.risk_level, RiskLevel::Command);
    assert!(matches!(
        win_old.actions.first(),
        Some(RuleAction::NativeMove { .. })
    ));
    assert!(!win_old.actions.iter().any(|a| matches!(
        a,
        RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
    )));
}

#[test]
fn builtin_rules_compile_cleanly_and_pass_blacklist_across_profiles() {
    let dir = builtin_rules_dir();

    // 1. Standard ASCII profile, Chinese username profile, and non-C: profile.
    for profile in [r"C:\Users\DevAlice", r"C:\Users\张三", r"D:\Users\Engineer"] {
        let rule_set = load_rules_from_dir(&dir, RuleSource::Builtin).unwrap();
        let env = EnvContext::from_user_profile(profile);
        let blacklist = ProtectedBlacklist::from_env(&env);

        // Every single rule must expand at least one concrete/wildcard path in a clean default env,
        // so no rule is dead when optional override env vars are unset.
        for loaded in rule_set.rules() {
            let def = &loaded.definition;
            let mut expanded_paths = Vec::new();
            for tpl in &def.match_spec.paths {
                if let PathExpansionOutcome::Expanded(exp) =
                    env.expand_path_template(tpl).expect("no env cycle")
                {
                    expanded_paths.push(exp.normalized);
                }
            }
            assert!(
                !expanded_paths.is_empty(),
                "rule '{}' had zero expanded paths under default profile '{profile}'",
                def.id
            );

            // Explicit defense-in-depth blacklist & container-root check per rule.
            blacklist
                .check_rule_compliance(def, &expanded_paths)
                .unwrap_or_else(|e| {
                    panic!(
                        "rule '{}' failed blacklist check under '{profile}': {e}",
                        def.id
                    )
                });

            let has_quarantine = def
                .actions
                .iter()
                .any(|a| matches!(a, RuleAction::Quarantine { .. }));
            let has_migrate = def
                .actions
                .iter()
                .any(|a| matches!(a, RuleAction::Migrate { .. }));

            let forbidden_container_roots = [
                env.get("USERPROFILE").unwrap().to_ascii_lowercase(),
                env.get("LOCALAPPDATA").unwrap().to_ascii_lowercase(),
                env.get("APPDATA").unwrap().to_ascii_lowercase(),
                format!(
                    r"{}\documents",
                    env.get("USERPROFILE").unwrap().to_ascii_lowercase()
                ),
                format!(
                    r"{}\desktop",
                    env.get("USERPROFILE").unwrap().to_ascii_lowercase()
                ),
                env.get("PROGRAMDATA").unwrap().to_ascii_lowercase(),
                env.get("PROGRAMFILES").unwrap().to_ascii_lowercase(),
            ];

            for p in &expanded_paths {
                if has_quarantine {
                    assert!(
                        blacklist.check_delete_forbidden(p).is_none(),
                        "rule '{}' with Quarantine targets delete-forbidden path '{p}'",
                        def.id
                    );
                    assert!(
                        !forbidden_container_roots.iter().any(|root| root == p),
                        "rule '{}' with Quarantine must never target container root '{p}'",
                        def.id
                    );
                }
                if has_migrate {
                    assert!(
                        blacklist.check_junction_forbidden(p).is_none(),
                        "rule '{}' with Migrate targets junction-forbidden path '{p}'",
                        def.id
                    );
                    assert!(
                        !forbidden_container_roots.iter().any(|root| root == p),
                        "rule '{}' with Migrate must never target container root '{p}'",
                        def.id
                    );
                }
            }
        }

        let engine = CompiledRuleEngine::compile(rule_set, env)
            .unwrap_or_else(|e| panic!("compile failed for profile '{profile}': {e}"));
        assert!(engine.diagnostics().exact_pattern_count > 100);
        assert!(engine.diagnostics().wildcard_pattern_count >= 25);
    }

    // 2. When all optional override env vars are populated, ZERO unresolved patterns may remain
    //    (catches any typo in `%VAR%` names across all 75 rules).
    let full_rule_set = load_rules_from_dir(&dir, RuleSource::Builtin).unwrap();
    let full_env = env_with_all_optional_vars(r"C:\Users\DevAlice");
    let full_engine = CompiledRuleEngine::compile(full_rule_set, full_env)
        .expect("compile with all optional env vars populated");
    assert!(
        full_engine.diagnostics().unresolved_patterns.is_empty(),
        "unexpected unresolved env vars (possible typo): {:?}",
        full_engine.diagnostics().unresolved_patterns
    );
}

#[test]
fn builtin_rules_match_representative_paths_and_protect_sensitive_targets() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\张三");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    let expected_hits: &[(&str, &str, RiskLevel, RuleCategory)] = &[
        // AI & model runtimes
        (
            r"C:\Users\张三\AppData\Local\uv\cache",
            "ai-uv-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Cursor\CachedExtensionVSIXs",
            "ai-cursor-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Code\GPUCache",
            "ai-vscode-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\.ollama\models",
            "ai-ollama-models",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\.cache\huggingface",
            "ai-huggingface-hub",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\Documents\ComfyUI\models",
            "ai-comfyui-models",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        // Dev package managers & containers
        (
            r"C:\Users\张三\AppData\Local\pnpm\store",
            "dev-pnpm-store",
            RiskLevel::Command,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\.cargo\registry\cache",
            "dev-cargo-registry-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
            "dev-docker-vhdx",
            RiskLevel::Command,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu24.04LTS_79rhkp1fndgsc\LocalState\ext4.vhdx",
            "dev-wsl-vhdx",
            RiskLevel::Command,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\JetBrains\RustRover2026.1\caches",
            "dev-jetbrains-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        // Windows system & heavyweights
        (
            r"C:\Windows\WinSxS",
            "win-winsxs",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
        (
            r"C:\Windows\System32",
            "win-system32",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
        (
            r"C:\System Volume Information",
            "win-system-volume-info",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
        (
            r"C:\$Recycle.Bin",
            "win-recycle-bin",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
        (
            r"C:\Users\张三\OneDrive",
            "win-onedrive-root",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
        (
            r"C:\hiberfil.sys",
            "win-hiberfil",
            RiskLevel::Command,
            RuleCategory::System,
        ),
        (
            r"C:\Windows\System32\DriverStore\FileRepository",
            "win-driverstore",
            RiskLevel::Command,
            RuleCategory::System,
        ),
        (
            r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
            "win-search-edb",
            RiskLevel::Command,
            RuleCategory::System,
        ),
        (
            r"C:\Windows\SoftwareDistribution\Download",
            "win-software-distribution",
            RiskLevel::Command,
            RuleCategory::System,
        ),
        (
            r"C:\Windows\Temp",
            "win-temp-dirs",
            RiskLevel::Safe,
            RuleCategory::System,
        ),
        // Social / IM (including Chinese profile + WeChat 3.x & 4.0)
        (
            r"C:\Users\张三\Documents\WeChat Files\wxid_开发测试\FileStorage\Cache",
            "im-wechat-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\Documents\xwechat_files\wxid_40beta\cache",
            "im-wechat-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\Documents\WeChat Files",
            "im-wechat-files",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\Documents\Tencent Files\12345678\nt_qq\nt_data\Pic\2026-12\Thumb",
            "im-qq-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\LarkShell\sdk_storage\user_01\cache",
            "im-feishu-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        // Office & Entertainment seed rules (E1.1)
        (
            r"C:\Users\张三\AppData\Local\Kingsoft\WPS Office\cache",
            "office-wps-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Adobe\Common\Media Cache Files",
            "ent-adobe-media-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        // Browsers
        (
            r"C:\Users\张三\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data",
            "browser-chrome-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\张三\AppData\Local\Microsoft\Edge\User Data\Profile 1\Code Cache",
            "browser-edge-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\张三\AppData\Local\Mozilla\Firefox\Profiles\abcd1234.default-release\cache2",
            "browser-firefox-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        // E1.2 P0 representative global + domestic hits across all 7 domains
        (
            r"C:\Users\张三\AppData\Roaming\Trae\GPUCache",
            "ai-trae-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\.trae\extensions",
            "ai-trae-extensions",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\.windsurf\extensions",
            "ai-windsurf-extensions",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Cursor\User\workspaceStorage",
            "ai-ide-workspace-storage",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Local\Microsoft\VisualStudio\17.0_abc123\Roslyn\Cache",
            "dev-vs-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\ProgramData\Package Cache",
            "dev-package-cache",
            RiskLevel::Forbidden,
            RuleCategory::Dev,
        ),
        (
            r"C:\ProgramData\Microsoft\VisualStudio\Packages",
            "dev-package-cache",
            RiskLevel::Forbidden,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\miniconda3\envs",
            "dev-conda-envs",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\uv\python",
            "dev-uv-python",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Microsoft\Outlook",
            "office-outlook-mail",
            RiskLevel::Migrate,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Local\Thunderbird\Profiles\abcd.default-release\cache2",
            "office-thunderbird-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Thunderbird\Profiles",
            "office-thunderbird-mail",
            RiskLevel::Migrate,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Local\Foxmail\Storage",
            "office-foxmail-data",
            RiskLevel::Migrate,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\baidu\BaiduNetdisk\Cache",
            "office-baidunetdisk-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\BaiduNetdiskDownload",
            "office-baidunetdisk-data",
            RiskLevel::Migrate,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\aDrive\GPUCache",
            "office-aliyundrive-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\QuarkCloudDrive\Code Cache",
            "office-quarkclouddrive-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Local\Google\DriveFS",
            "office-cloud-sync-roots",
            RiskLevel::Forbidden,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\Dropbox",
            "office-cloud-sync-roots",
            RiskLevel::Forbidden,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\iCloudDrive",
            "office-cloud-sync-roots",
            RiskLevel::Forbidden,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Telegram Desktop\tdata\user_data\media_cache",
            "social-telegram-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Telegram Desktop",
            "social-telegram-data",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\discord\GPUCache",
            "social-discord-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Local\JianyingPro\User Data\Cache",
            "ent-jianying-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\JianyingPro\User Data\Projects",
            "ent-jianying-projects",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\Steam\htmlcache",
            "ent-steam-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Program Files (x86)\Steam\steamapps",
            "ent-steam-library",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\EpicGamesLauncher\Saved\webcache_4430",
            "ent-epic-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\Battle.net\BrowserCache",
            "ent-battlenet-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Tencent\WeGame\cache",
            "ent-wegame-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\HoYoPlay\webCache",
            "ent-hoyoplay-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\Tencent\QQBrowser\User Data\Default\Cache\Cache_Data",
            "browser-qqbrowser-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\360se6\User Data\Default\Cache\Cache_Data",
            "browser-360-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\张三\AppData\Local\Quark\User Data\Default\GPUCache",
            "browser-quark-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\SogouExplorer\Webkit\Cache",
            "browser-sogou-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Windows\Installer",
            "win-installer-cache",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
        (
            r"C:\Windows.old",
            "win-windows-old",
            RiskLevel::Command,
            RuleCategory::System,
        ),
        // E1.3 P1 second batch representative hits across AI / Dev / Office / Social / Entertainment
        (
            r"C:\Users\张三\.triton\cache",
            "ai-triton-inductor-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Local\Temp\torchinductor_dev",
            "ai-triton-inductor-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\CherryStudio\GPUCache",
            "ai-desktop-chat-caches",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\xyz.chatboxapp.app\Cache",
            "ai-desktop-chat-caches",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Jan\Code Cache",
            "ai-desktop-chat-caches",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\jan\models",
            "ai-jan-models",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\StabilityMatrix\Models",
            "ai-sd-forge-models",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\张三\AppData\Local\UnrealEngine\Common\DerivedDataCache",
            "dev-unreal-ddc",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Unity\cache\GiCache",
            "dev-unity-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Unity\Editor\Editor-prev.log",
            "dev-unity-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Unity\Asset Store-5.x",
            "dev-unity-assets",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\Documents\Virtual Machines",
            "dev-vm-images",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\VirtualBox VMs",
            "dev-vm-images",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\containers\podman\machine\wsl\wsldist\ext4.vhdx",
            "dev-podman-machine",
            RiskLevel::Command,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\.cache\puppeteer",
            "dev-e2e-browser-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Cypress\Cache",
            "dev-e2e-browser-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Local\Pub\Cache",
            "dev-flutter-pub-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Notion\DawnCache",
            "office-notion-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\yuque-desktop\Cache",
            "office-yuque-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Local\Microsoft\Office\16.0\Wef",
            "office-msoffice-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Local\Microsoft\Office\16.0\OfficeFileCache",
            "office-msoffice-upload-cache",
            RiskLevel::Migrate,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\kingsoft\office6\backup",
            "office-wps-backup",
            RiskLevel::Migrate,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\张三\AppData\Local\Tencent\WeMeet\Cache",
            "social-tencent-meeting-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\Documents\WeMeet",
            "social-tencent-meeting-recordings",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Zoom\data\CefCache",
            "social-zoom-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\Documents\Zoom",
            "social-zoom-recordings",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Slack\Service Worker\CacheStorage",
            "social-slack-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Microsoft\Teams\blob_storage",
            "social-teams-cache",
            RiskLevel::Safe,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\LarkShell\sdk_storage",
            "social-feishu-data",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\Documents\Feishu",
            "social-feishu-data",
            RiskLevel::Migrate,
            RuleCategory::Social,
        ),
        (
            r"C:\Users\张三\AppData\Local\NetEase\CloudMusic\Cache",
            "ent-netease-music-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\Tencent\QQMusic\Cache",
            "ent-qqmusic-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\Spotify\Data",
            "ent-spotify-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\bilibili\GPUCache",
            "ent-bilibili-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\Videos\bilibili",
            "ent-bilibili-downloads",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Roaming\obs-studio\crashes",
            "ent-obs-logs",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\ProgramData\BlueStacks_nxt\Engine",
            "ent-android-emulators",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\Documents\MuMu共享文件夹",
            "ent-android-emulators",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\张三\AppData\Local\Netease\MuMuPlayer-12.0\vms",
            "ent-android-emulators",
            RiskLevel::Migrate,
            RuleCategory::Entertainment,
        ),
    ];

    for &(path, expected_id, expected_risk, expected_cat) in expected_hits {
        let hit = engine
            .match_path(path)
            .unwrap_or_else(|| panic!("expected path '{path}' to match rule '{expected_id}'"));
        assert_eq!(hit.rule_id, expected_id, "wrong rule matched for '{path}'");
        assert_eq!(hit.risk_level, expected_risk, "wrong risk for '{path}'");
        assert_eq!(hit.category, expected_cat, "wrong category for '{path}'");
    }

    // Negative safety tests: sensitive user configs, credentials, chat DBs, and other-user
    // profiles must NEVER match any Safe rule.
    let sensitive_never_safe = [
        r"C:\Users\张三\AppData\Roaming\Cursor\User\settings.json",
        r"C:\Users\张三\AppData\Roaming\Code\User\globalStorage\state.vscdb",
        r"C:\Users\张三\AppData\Roaming\Claude\claude_desktop_config.json",
        r"C:\Users\张三\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        r"C:\Users\张三\AppData\Local\Google\Chrome\User Data\Default\Cookies",
        r"C:\Users\张三\AppData\Local\Microsoft\Edge\User Data\Default\Bookmarks",
        r"C:\Users\张三\Documents\WeChat Files\wxid_开发测试\Msg\MSG0.db",
        r"C:\Users\张三\Documents\WeChat Files\wxid_开发测试\FileStorage\File\2026-12\合同.pdf",
        r"C:\Users\张三\Documents\Tencent Files\12345678\Image\Group2\photo.jpg",
        r"C:\Users\张三\AppData\Local\github-copilot\hosts.json",
        r"C:\Users\张三\AppData\Roaming\kingsoft\wps\addons\pool\component.dll",
        r"C:\Windows\SoftwareDistribution\DataStore\Logs\edb.log",
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Users\Administrator\AppData\Local\uv\cache",
        // REV-R1-014: WXWork account Cache contains work attachments & chat media — NEVER Safe.
        r"C:\Users\张三\Documents\WXWork\16888\Cache",
        r"C:\Users\张三\Documents\WXWork\16888\Cache\File\2026-12\合同.pdf",
        // E1.2 Spec 04 §3: IDE workspaceStorage, credentials, cloud sync roots, installer caches,
        // backups, game saves, and anti-cheat directories must NEVER match a Safe rule.
        r"C:\Users\张三\AppData\Roaming\Code\User\workspaceStorage",
        r"C:\Users\张三\AppData\Roaming\Cursor\User\workspaceStorage",
        r"C:\Users\张三\AppData\Roaming\Windsurf\User\workspaceStorage",
        r"C:\Users\张三\AppData\Roaming\Trae\User\workspaceStorage",
        r"C:\Users\张三\AppData\Roaming\Trae\User\settings.json",
        r"C:\Users\张三\AppData\Roaming\Trae\User\globalStorage\state.vscdb",
        r"C:\Users\张三\AppData\Roaming\Telegram Desktop\tdata",
        r"C:\Users\张三\AppData\Roaming\Telegram Desktop\tdata\key_datas",
        r"C:\Users\张三\AppData\Roaming\discord\Local Storage",
        r"C:\Users\张三\AppData\Roaming\discord\Local Storage\leveldb",
        r"C:\Users\张三\AppData\Roaming\kingsoft\office6\backup",
        r"C:\Windows\Installer",
        r"C:\Windows\Installer\12345.msi",
        r"C:\Windows.old",
        r"C:\Windows.old\Windows\System32",
        r"C:\ProgramData\Package Cache",
        r"C:\ProgramData\Microsoft\VisualStudio\Packages",
        r"C:\Users\张三\AppData\Local\Google\DriveFS",
        r"C:\Users\张三\Dropbox",
        r"C:\Users\张三\iCloudDrive",
        r"C:\Users\张三\AppData\Local\Packages\AppleInc.iCloud_nzyj5cx40ttqa",
        r"C:\Users\张三\AppData\Local\Microsoft\Outlook",
        r"C:\Users\张三\AppData\Local\Microsoft\Outlook\work.ost",
        r"C:\Users\张三\AppData\Local\JianyingPro\User Data\Projects",
        r"C:\Program Files (x86)\Steam\userdata\100001\config",
        r"C:\Program Files\Riot Vanguard",
        r"C:\Program Files (x86)\EasyAntiCheat",
        r"C:\Program Files\Common Files\BattlEye",
        r"C:\Program Files\AntiCheatExpert",
        // E1.3 P1 sensitive user assets, MSIX Teams, chat DBs, OBS scenes, recordings & VMs must NEVER match Safe.
        r"C:\Users\张三\AppData\Roaming\CherryStudio\Data",
        r"C:\Users\张三\AppData\Roaming\xyz.chatboxapp.app\config.json",
        r"C:\Users\张三\AppData\Roaming\Jan\data\models",
        r"C:\Users\张三\AppData\Roaming\StabilityMatrix\Models",
        r"C:\Users\张三\Documents\Virtual Machines\Win11\disk.vmdk",
        r"C:\Users\张三\VirtualBox VMs\Ubuntu\Ubuntu.vdi",
        r"C:\Users\张三\AppData\Roaming\Microsoft\Templates\Normal.dotm",
        r"C:\Users\张三\Documents\WeMeet\2026-12-09\meeting.mp4",
        r"C:\Users\张三\Documents\Zoom\2026-12-09\video.mp4",
        r"C:\Users\张三\AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams",
        r"C:\Users\张三\AppData\Roaming\obs-studio\basic\scenes",
        r"C:\Users\张三\Videos\bilibili\123456\video.m4s",
        r"C:\ProgramData\BlueStacks_nxt\Engine\Pie64\Data.vhdx",
    ];
    for path in sensitive_never_safe {
        if let Some(hit) = engine.match_path(path) {
            assert_ne!(
                hit.risk_level,
                RiskLevel::Safe,
                "sensitive path '{path}' must NEVER match Safe rule '{}'",
                hit.rule_id
            );
        }
    }
}

#[test]
fn builtin_rules_env_override_paths_activate_when_env_vars_are_set() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let env = env_with_all_optional_vars(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    assert_eq!(
        engine
            .match_path(r"D:\AIModels\Ollama")
            .expect("match redirected OLLAMA_MODELS")
            .rule_id,
        "ai-ollama-models"
    );
    assert_eq!(
        engine
            .match_path(r"D:\AIModels\HuggingFace")
            .expect("match redirected HF_HOME")
            .rule_id,
        "ai-huggingface-hub"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\uv")
            .expect("match redirected UV_CACHE_DIR")
            .rule_id,
        "ai-uv-cache"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\cargo\registry\cache")
            .expect("match redirected CARGO_HOME")
            .rule_id,
        "dev-cargo-registry-cache"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\pnpm\store")
            .expect("match redirected PNPM_HOME")
            .rule_id,
        "dev-pnpm-store"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevTools\conda-envs")
            .expect("match redirected CONDA_ENVS_DIRS")
            .rule_id,
        "dev-conda-envs"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevTools\uv-python")
            .expect("match redirected UV_PYTHON_INSTALL_DIR")
            .rule_id,
        "dev-uv-python"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\triton")
            .expect("match redirected TRITON_CACHE_DIR")
            .rule_id,
        "ai-triton-inductor-cache"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\UnrealDDC")
            .expect("match redirected UE-LocalDataCachePath")
            .rule_id,
        "dev-unreal-ddc"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\puppeteer")
            .expect("match redirected PUPPETEER_CACHE_DIR")
            .rule_id,
        "dev-e2e-browser-caches"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\cypress")
            .expect("match redirected CYPRESS_CACHE_FOLDER")
            .rule_id,
        "dev-e2e-browser-caches"
    );
    assert_eq!(
        engine
            .match_path(r"D:\DevCache\pub-cache")
            .expect("match redirected PUB_CACHE")
            .rule_id,
        "dev-flutter-pub-cache"
    );
}

#[test]
fn builtin_rules_have_no_duplicate_or_shadowed_expanded_paths() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let env = env_with_all_optional_vars(r"C:\Users\DevAlice");

    let mut global_seen: BTreeMap<String, String> = BTreeMap::new();
    for loaded in rule_set.rules() {
        let def = &loaded.definition;
        let mut local_templates = BTreeSet::new();
        for tpl in &def.match_spec.paths {
            assert!(
                local_templates.insert(tpl.to_ascii_lowercase()),
                "rule '{}' declares duplicate path template '{}'",
                def.id,
                tpl
            );
            if let PathExpansionOutcome::Expanded(exp) =
                env.expand_path_template(tpl).expect("expand path")
            {
                if let Some(prev_id) = global_seen.get(&exp.normalized) {
                    assert_eq!(
                        prev_id, &def.id,
                        "expanded path '{}' collides between rule '{}' and rule '{}'",
                        exp.normalized, prev_id, def.id
                    );
                } else {
                    global_seen.insert(exp.normalized, def.id.clone());
                }
            }
        }
    }
}

#[test]
fn rev_r1_014_and_018_windows_system_cache_rules_enforce_children_only_and_wecom_safety() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set.clone(), env).unwrap();

    // REV-R1-014: Global cache & AppData Log still hit im-wecom-cache, while per-account Cache does not.
    assert_eq!(
        engine
            .match_path(r"C:\Users\DevAlice\Documents\WXWork\Global\Cache")
            .unwrap()
            .rule_id,
        "im-wecom-cache"
    );
    assert_eq!(
        engine
            .match_path(r"C:\Users\DevAlice\AppData\Roaming\Tencent\WXWork\Log")
            .unwrap()
            .rule_id,
        "im-wecom-cache"
    );
    assert!(
        engine
            .match_path(r"C:\Users\DevAlice\Documents\WXWork\16888\Cache")
            .is_none_or(|m| m.risk_level != RiskLevel::Safe),
        "WXWork account Cache must never match a Safe rule"
    );

    // REV-R1-018: All builtin rules with `Quarantine` targeting special Windows system ACL
    // directories under `%WINDIR%\` or `%PROGRAMDATA%\Microsoft\Windows\` (excluding single-file
    // entries such as `%WINDIR%\MEMORY.DMP`) must set `children_only: true`.
    let must_be_children_only = [
        "win-software-distribution",
        "win-delivery-optimization",
        "win-temp-dirs",
        "win-system-logs",
    ];
    for rule_id in must_be_children_only {
        let loaded = rule_set
            .rules()
            .iter()
            .find(|r| r.definition.id == rule_id)
            .unwrap_or_else(|| panic!("missing builtin rule '{rule_id}'"));
        let quarantine_actions: Vec<bool> = loaded
            .definition
            .actions
            .iter()
            .filter_map(|a| match a {
                RuleAction::Quarantine { children_only, .. } => Some(*children_only),
                _ => None,
            })
            .collect();
        assert!(
            !quarantine_actions.is_empty(),
            "expected quarantine action on '{rule_id}'"
        );
        assert!(
            quarantine_actions.iter().all(|&co| co),
            "system ACL directory rule '{rule_id}' must set children_only: true"
        );
    }

    // Dynamic full-ruleset scan so no future `%WINDIR%\` or `%PROGRAMDATA%\Microsoft\Windows\`
    // directory-level quarantine rule can omit `children_only: true`.
    for loaded in rule_set.rules() {
        let paths = &loaded.definition.match_spec.paths;
        let has_single_file_dmp = paths
            .iter()
            .any(|p| p.to_ascii_uppercase().ends_with("MEMORY.DMP"));
        if has_single_file_dmp {
            continue;
        }
        let targets_windows_system_dir = paths.iter().any(|p| {
            let up = p.to_ascii_uppercase();
            up.starts_with(r"%WINDIR%\")
                || up.starts_with(r"%SYSTEMROOT%\")
                || up.starts_with(r"%PROGRAMDATA%\MICROSOFT\WINDOWS\")
        });
        if targets_windows_system_dir {
            for action in &loaded.definition.actions {
                if let RuleAction::Quarantine { children_only, .. } = action {
                    assert!(
                        *children_only,
                        "REV-R1-018: builtin rule '{}' targeting Windows system directory must set children_only: true",
                        loaded.definition.id
                    );
                }
            }
        }
    }
}

#[test]
fn rev_r1_015_hostile_optional_env_vars_and_quoted_paths_do_not_break_builtin_compile() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let mut env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    // Common real-world dev machine env vars that previously aborted app startup:
    env.set("PLAYWRIGHT_BROWSERS_PATH", "0");
    env.set("PIP_CACHE_DIR", "off");
    env.set("ANDROID_HOME", r#""D:\Sdk""#);
    env.set("HF_HOME", r"C:\Users\DevAlice\OneDrive\HF");
    env.set("UV_CACHE_DIR", r"%UV_CACHE_DIR%\nested");

    let engine = CompiledRuleEngine::compile(rule_set, env)
        .expect("host optional env quirks must not break builtin rule compilation");

    // Quoted ANDROID_HOME should be stripped cleanly and remain active!
    let android_hit = engine
        .match_path(r"D:\Sdk")
        .expect("quoted ANDROID_HOME should unquote and match dev-android-sdk");
    assert_eq!(android_hit.rule_id, "dev-android-sdk");

    // Invalid/protected/cyclic optional templates should be recorded in diagnostics instead of failing.
    let skipped_ids: Vec<&str> = engine
        .diagnostics()
        .skipped_env_patterns
        .iter()
        .map(|s| s.rule_id.as_str())
        .collect();
    assert!(skipped_ids.contains(&"dev-playwright-browsers"));
    assert!(skipped_ids.contains(&"dev-pip-cache"));
    assert!(skipped_ids.contains(&"ai-huggingface-hub"));
    assert!(skipped_ids.contains(&"ai-uv-cache"));

    // User rules MUST still fail hard on blacklist violations (no silent skip for User rules).
    let bad_user_yaml = r#"
id: user-bad-onedrive
name: 非法用户规则
category: ai_dev
risk_level: safe
match:
  paths:
    - "%HF_HOME%"
explain:
  summary: "bad"
  impact: "bad"
actions:
  - type: quarantine
    label: "清理"
"#;
    let user_rules = core_rules::parse_rules_yaml(bad_user_yaml, RuleSource::User, None).unwrap();
    let mut env2 = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    env2.set("HF_HOME", r"C:\Users\DevAlice\OneDrive\HF");
    let err =
        CompiledRuleEngine::compile(core_rules::RuleSet::from_loaded(user_rules).unwrap(), env2)
            .unwrap_err();
    assert!(matches!(
        err,
        core_rules::RuleError::BlacklistViolation { .. }
    ));
}

#[test]
fn e1_2_high_risk_protected_paths_block_delete_and_junction_in_blacklist() {
    let env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    let bl = ProtectedBlacklist::from_env(&env);

    // 1. C:\Windows\Installer & C:\Windows.old must block both Delete and Junction.
    for path in [
        r"C:\Windows\Installer",
        r"C:\Windows\Installer\12345.msp",
        r"C:\Windows.old",
        r"C:\Windows.old\Windows\System32",
        r"C:\Windows.old\Users\DevAlice\AppData\Local\Temp",
    ] {
        assert_eq!(
            bl.check_delete_forbidden(path),
            Some(ProtectedPathKind::WindowsRoot),
            "expected delete blacklist to block '{path}'"
        );
        assert_eq!(
            bl.check_junction_forbidden(path),
            Some(ProtectedPathKind::WindowsRoot),
            "expected junction blacklist to block '{path}'"
        );
        assert!(
            bl.is_protected_subtree_pruned(path),
            "expected '{path}' to be pruned from generic fingerprinting"
        );
        assert_eq!(
            bl.classify_structural_container(path),
            None,
            "'{path}' must NOT be classified as a structural container"
        );
    }

    // 2. International bidirectional cloud sync roots & MSIX iCloud container must block Delete & Junction.
    for (path, expected_kind) in [
        (
            r"C:\Users\DevAlice\AppData\Local\Google\DriveFS",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Google\DriveFS\1024\content_cache",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            r"C:\Users\DevAlice\Dropbox",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            r"C:\Users\DevAlice\Dropbox\SharedWork",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            r"C:\Users\DevAlice\iCloudDrive",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            r"C:\Users\DevAlice\iCloudDrive\Desktop",
            ProtectedPathKind::OneDriveRoot,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Packages\AppleInc.iCloud_nzyj5cx40ttqa",
            ProtectedPathKind::LocalAppDataPackages,
        ),
    ] {
        assert_eq!(
            bl.check_delete_forbidden(path),
            Some(expected_kind),
            "expected delete blacklist to block cloud sync path '{path}'"
        );
        assert_eq!(
            bl.check_junction_forbidden(path),
            Some(expected_kind),
            "expected junction blacklist to block cloud sync path '{path}'"
        );
        assert!(
            bl.is_protected_subtree_pruned(path),
            "expected cloud sync path '{path}' to be pruned"
        );
    }

    // 3. Enclosing `AppData\Local\Google` is protected as an EnclosingContainer (cannot delete/Junction
    //    whole folder), yet sibling Chrome cache inside `Google\Chrome` remains cleanable!
    let google_dir = r"C:\Users\DevAlice\AppData\Local\Google";
    assert_eq!(
        bl.check_delete_forbidden(google_dir),
        Some(ProtectedPathKind::OneDriveRoot)
    );
    assert_eq!(
        bl.check_junction_forbidden(google_dir),
        Some(ProtectedPathKind::OneDriveRoot)
    );
    assert_eq!(
        bl.classify_structural_container(google_dir),
        Some(StructuralContainerKind::EnclosingContainer)
    );
    assert!(!bl.is_protected_subtree_pruned(google_dir));
    assert_eq!(
        bl.check_delete_forbidden(
            r"C:\Users\DevAlice\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data"
        ),
        None
    );

    // 4. Synthetic Quarantine / Migrate rules targeting Installer, Windows.old, or cloud sync roots
    //    (including wildcard variants) MUST be rejected by `check_rule_compliance`.
    let make_rule = |action: RuleAction| RuleDefinition {
        id: "test-e12-guard".to_string(),
        name: "guard".to_string(),
        category: RuleCategory::System,
        risk_level: RiskLevel::Safe,
        match_spec: RuleMatchSpec {
            paths: vec![r"C:\Placeholder".to_string()],
            exclude_paths: vec![],
            min_size_bytes: None,
        },
        explain: RuleExplain {
            summary: "s".to_string(),
            impact: "i".to_string(),
        },
        actions: vec![action],
    };
    let q_rule = make_rule(RuleAction::Quarantine {
        label: "q".to_string(),
        children_only: false,
    });
    let m_rule = make_rule(RuleAction::Migrate {
        label: "m".to_string(),
        default_subdir: Some("Sub".to_string()),
    });

    for bad_pattern in [
        r"c:\windows\installer",
        r"c:\windows\installer\*",
        r"c:\windows.old",
        r"c:\windows.old\*",
        r"c:\users\devalice\appdata\local\google\drivefs",
        r"c:\users\*\appdata\local\google\drivefs\*",
        r"c:\users\devalice\dropbox",
        r"c:\users\*\dropbox\*",
        r"c:\users\devalice\iclouddrive",
        r"c:\users\*\iclouddrive\*",
        r"c:\users\devalice\appdata\local\packages\appleinc.icloud_*",
    ] {
        assert!(
            bl.check_rule_compliance(&q_rule, &[bad_pattern.to_string()])
                .is_err(),
            "Quarantine rule targeting '{bad_pattern}' MUST fail blacklist compliance"
        );
        assert!(
            bl.check_rule_compliance(&m_rule, &[bad_pattern.to_string()])
                .is_err(),
            "Migrate rule targeting '{bad_pattern}' MUST fail blacklist compliance"
        );
    }
}

#[test]
fn builtin_rules_cover_modern_ai_tools_updaters_and_desktop_caches() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let env = EnvContext::from_user_profile(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set, env).unwrap();

    let expected: &[(&str, &str, RiskLevel)] = &[
        (
            r"C:\Users\DevAlice\.gemini\antigravity-cli\brain",
            "ai-gemini-sessions",
            RiskLevel::Migrate,
        ),
        (
            r"C:\Users\DevAlice\.gemini\antigravity\code_tracker",
            "ai-gemini-caches",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\.codex\sessions",
            "ai-codex-sessions",
            RiskLevel::Migrate,
        ),
        (
            r"C:\Users\DevAlice\.cache\codex-runtimes",
            "ai-codex-runtimes-cache",
            RiskLevel::Migrate,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Packages\OpenAI.CodexPrimaryRuntime.v26-1130-87-0_2p2nqsd0c76g0",
            "ai-codex-uwp-runtime",
            RiskLevel::Command,
        ),
        (
            r"C:\Users\DevAlice\.claude\debug",
            "ai-claude-code-caches",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\.claude\projects",
            "ai-claude-code-sessions",
            RiskLevel::Migrate,
        ),
        (
            r"C:\Users\DevAlice\.cursor\projects",
            "ai-cursor-projects",
            RiskLevel::Migrate,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\JetBrains\Toolbox\cache\download",
            "dev-jetbrains-caches",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Unity\cache\npm",
            "dev-unity-cache",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Microsoft\PowerToys\Updates",
            "win-powertoys-updates",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\patchbay-updater\pending",
            "win-electron-updater-caches",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Tencent\xwechat\log",
            "im-wechat-cache",
            RiskLevel::Safe,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Tencent\xwechat\xplugin",
            "im-xwechat-runtime-data",
            RiskLevel::Migrate,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\kingsoft\wps\addons\pool",
            "office-wps-addons-pool",
            RiskLevel::Migrate,
        ),
    ];

    for &(path, expected_id, expected_risk) in expected {
        let hit = engine
            .match_path(path)
            .unwrap_or_else(|| panic!("expected builtin rule match for '{path}'"));
        assert_eq!(hit.rule_id, expected_id, "wrong rule for '{path}'");
        assert_eq!(hit.risk_level, expected_risk, "wrong risk for '{path}'");
    }
}

#[test]
fn builtin_rules_cover_2026_dev_ai_caches_and_protect_sensitive_siblings() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    let env = env_with_all_optional_vars(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set.clone(), env).unwrap();

    // 1. Verify positive matches for 2026 dev/AI/creative rules and env-var overrides.
    let expected: &[(&str, &str, RiskLevel, RuleCategory)] = &[
        (
            r"C:\Users\DevAlice\AppData\Local\rattler\cache",
            "dev-pixi-rattler-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\pixi",
            "dev-pixi-rattler-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\rattler",
            "dev-pixi-rattler-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Mozilla\sccache\cache",
            "dev-compiler-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\sccache",
            "dev-compiler-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\ccache",
            "dev-compiler-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\ccache",
            "dev-compiler-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\pypoetry\Cache\artifacts",
            "dev-python-poetry-pdm-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\pypoetry\Cache\cache",
            "dev-python-poetry-pdm-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\pdm\Cache",
            "dev-python-poetry-pdm-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\deno\npm",
            "dev-deno-zig-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\deno",
            "dev-deno-zig-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\zig",
            "dev-deno-zig-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\zig",
            "dev-deno-zig-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"D:\DevCache\bun",
            "dev-bun-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Kiro\CachedExtensionVSIXs",
            "ai-kiro-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.kiro\extensions",
            "ai-kiro-extensions",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Antigravity\CachedExtensionVSIXs",
            "ai-antigravity-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Windsurf\CachedExtensionVSIXs",
            "ai-windsurf-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Antigravity\User\workspaceStorage",
            "ai-ide-workspace-storage",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Kiro\User\workspaceStorage",
            "ai-ide-workspace-storage",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.lmstudio\server-logs",
            "ai-lmstudio-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\Documents\ComfyUI\temp",
            "ai-comfyui-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\NVIDIA\OptixCache",
            "ai-cuda-nv-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Blender Foundation\Blender\Cache",
            "ent-blender-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
    ];

    for &(path, expected_id, expected_risk, expected_cat) in expected {
        let hit = engine
            .match_path(path)
            .unwrap_or_else(|| panic!("expected 2026 builtin rule match for '{path}'"));
        assert_eq!(hit.rule_id, expected_id, "wrong rule for '{path}'");
        assert_eq!(hit.risk_level, expected_risk, "wrong risk for '{path}'");
        assert_eq!(hit.category, expected_cat, "wrong category for '{path}'");
    }

    // 2. Non-destructive extension rule must never offer Quarantine.
    let kiro_ext = &rule_set.get("ai-kiro-extensions").unwrap().definition;
    assert_eq!(kiro_ext.risk_level, RiskLevel::Migrate);
    assert!(!kiro_ext
        .actions
        .iter()
        .any(|a| matches!(a, RuleAction::Quarantine { .. })));

    // 3. Sensitive sibling directories (virtualenvs, configs, user outputs, credentials, addons)
    //    must NEVER match any Safe rule.
    let sensitive_siblings = [
        r"C:\Users\DevAlice\AppData\Local\pypoetry\Cache",
        r"C:\Users\DevAlice\AppData\Local\pypoetry\Cache\virtualenvs",
        r"C:\Users\DevAlice\AppData\Local\pypoetry\Cache\virtualenvs\my-app-py3.12",
        r"C:\Users\DevAlice\.pixi\envs",
        r"C:\Users\DevAlice\.pixi\bin",
        r"C:\Users\DevAlice\AppData\Roaming\Kiro\User\settings.json",
        r"C:\Users\DevAlice\AppData\Roaming\Kiro\User\globalStorage\state.vscdb",
        r"C:\Users\DevAlice\AppData\Roaming\Antigravity\User\settings.json",
        r"C:\Users\DevAlice\Documents\ComfyUI\output",
        r"C:\Users\DevAlice\Documents\ComfyUI\custom_nodes",
        r"C:\Users\DevAlice\.lmstudio\conversations",
        r"C:\Users\DevAlice\.lmstudio\extensions\backends",
        r"C:\Users\DevAlice\AppData\Roaming\Blender Foundation\Blender\4.3\config\userpref.blend",
        r"C:\Users\DevAlice\.deno\bin\deno.exe",
    ];
    for path in sensitive_siblings {
        if let Some(hit) = engine.match_path(path) {
            assert_ne!(
                hit.risk_level,
                RiskLevel::Safe,
                "sensitive sibling path '{path}' must NEVER match Safe rule '{}'",
                hit.rule_id
            );
        }
    }
}

#[test]
fn builtin_rules_v2_ga_200_plus_coverage_and_strict_negative_guardrails() {
    let rule_set = load_rules_from_dir(&builtin_rules_dir(), RuleSource::Builtin).unwrap();
    assert!(
        rule_set.len() >= 200,
        "v2.0 GA rule library must contain >= 200 rules, got {}",
        rule_set.len()
    );

    let env = env_with_all_optional_vars(r"C:\Users\DevAlice");
    let engine = CompiledRuleEngine::compile(rule_set.clone(), env).unwrap();
    assert!(
        engine.diagnostics().unresolved_patterns.is_empty(),
        "all 200+ builtin rules must expand cleanly when optional env vars are set: {:?}",
        engine.diagnostics().unresolved_patterns
    );

    // 1. Positive matches for every v2.0 GA added rule (including env-var overrides).
    let expected_hits: &[(&str, &str, RiskLevel, RuleCategory)] = &[
        // AI & local model ecosystem (+17)
        (
            r"C:\Users\DevAlice\AppData\Local\Ollama\logs",
            "ai-ollama-logs",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.cache\huggingface\datasets",
            "ai-huggingface-datasets",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"D:\AIModels\HuggingFaceDatasets",
            "ai-huggingface-datasets",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.cache\huggingface\xet",
            "ai-huggingface-xet-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"D:\DevCache\hf-xet",
            "ai-huggingface-xet-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.lmstudio\extensions\backends",
            "ai-lmstudio-backends",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\stable-diffusion-webui\models",
            "ai-sd-webui-models",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\llama.cpp",
            "ai-llamacpp-cache",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"D:\AIModels\LlamaCpp",
            "ai-llamacpp-cache",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.open-webui",
            "ai-openwebui-data",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.cache\vllm",
            "ai-vllm-flashinfer-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"D:\DevCache\flashinfer",
            "ai-vllm-flashinfer-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.cache\wandb",
            "ai-wandb-tensorboard-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\NVIDIA\TensorRT",
            "ai-tensorrt-onnx-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.cache\ultralytics",
            "ai-ml-pretrained-weights",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Code - Insiders\GPUCache",
            "ai-vscode-insiders-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.vscode-insiders\extensions",
            "ai-vscode-insiders-extensions",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Code - Insiders\User\workspaceStorage",
            "ai-ide-workspace-storage",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.antigravity\extensions",
            "ai-antigravity-extensions",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Zed\languages",
            "ai-zed-extensions",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\.continue\index",
            "ai-continue-opencode-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\opencode\cache",
            "ai-continue-opencode-cache",
            RiskLevel::Safe,
            RuleCategory::Ai,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\CherryStudio\Data",
            "ai-cherry-studio-data",
            RiskLevel::Migrate,
            RuleCategory::Ai,
        ),
        // Developer toolchains, game engines, containers & DBs (+31)
        (
            r"C:\Users\DevAlice\.cargo\git\checkouts",
            "dev-cargo-git-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.rustup\toolchains",
            "dev-rustup-toolchains",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\sdk\go1.24.2",
            "dev-go-sdk-versions",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\golangci-lint",
            "dev-golangci-lint-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.android\build-cache",
            "dev-android-build-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.gradle\daemon",
            "dev-gradle-daemon-logs",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.jdks",
            "dev-jdks-toolchains",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Coursier\cache",
            "dev-sbt-coursier-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\UnityHub\Cache",
            "dev-unity-hub-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Program Files\Unity\Hub\Editor",
            "dev-unity-editors",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\LocalLow\Unity\Caches",
            "dev-unity-locallow-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\UnrealEngine\5.5\Saved\Logs",
            "dev-unreal-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\ProgramData\Epic\EpicGamesLauncher\VaultCache",
            "dev-unreal-vault-cache",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Godot\shader_cache",
            "dev-godot-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Godot\export_templates",
            "dev-godot-templates",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.mamba\pkgs",
            "dev-mamba-pkgs",
            RiskLevel::Command,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\ruff\cache",
            "dev-python-linters-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.cache\pre-commit",
            "dev-python-linters-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\turbo\cache",
            "dev-corepack-monorepo-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\nvm",
            "dev-node-version-managers",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.cache\selenium",
            "dev-selenium-browser-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\JetBrains\Toolbox\apps",
            "dev-jetbrains-toolbox-apps",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\JetBrains\IntelliJIdea2026.1\jcef_cache",
            "dev-jetbrains-jcef-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Docker\log",
            "dev-docker-desktop-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Postman\GPUCache",
            "dev-api-git-desktop-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\_bazel_DevAlice",
            "dev-bazel-conan-cache",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.conan2\p",
            "dev-bazel-conan-cache",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\terraform.d\plugin-cache",
            "dev-cloud-iac-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.kube\cache",
            "dev-cloud-iac-caches",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Composer\files",
            "dev-composer-ruby-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\NuGet\http-cache",
            "dev-dotnet-http-symbol-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\msys64\var\cache\pacman\pkg",
            "dev-msys2-pacman-cache",
            RiskLevel::Safe,
            RuleCategory::Dev,
        ),
        (
            r"C:\ProgramData\PostgreSQL",
            "dev-local-databases",
            RiskLevel::Migrate,
            RuleCategory::Dev,
        ),
        (
            r"C:\Users\DevAlice\.ssh",
            "dev-credentials-ssh-gpg",
            RiskLevel::Forbidden,
            RuleCategory::Dev,
        ),
        // Creative / Browsers / Office / Windows (+12)
        (
            r"C:\Users\DevAlice\AppData\Roaming\Blackmagic Design\DaVinci Resolve\Support\logs",
            "ent-davinci-resolve-logs",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Adobe\CameraRaw\Cache2",
            "ent-adobe-cameraraw-logs",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Figma\GPUCache",
            "ent-figma-cache",
            RiskLevel::Safe,
            RuleCategory::Entertainment,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\zen\Profiles\abc123.default\cache2",
            "browser-zen-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Google\Chrome SxS\User Data\Default\Cache\Cache_Data",
            "browser-chromium-canary-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Microsoft\Edge Beta\User Data\Default\Code Cache",
            "browser-edge-beta-dev-cache",
            RiskLevel::Safe,
            RuleCategory::Browser,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\obsidian\GPUCache",
            "office-obsidian-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Logseq\Cache",
            "office-logseq-typora-cache",
            RiskLevel::Safe,
            RuleCategory::Office,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\1Password",
            "office-password-managers",
            RiskLevel::Forbidden,
            RuleCategory::Office,
        ),
        (
            r"C:\NVIDIA\DisplayDriver",
            "win-gpu-installer-residue",
            RiskLevel::Safe,
            RuleCategory::System,
        ),
        (
            r"C:\Users\DevAlice\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db",
            "win-explorer-thumb-cache",
            RiskLevel::Safe,
            RuleCategory::System,
        ),
        (
            r"C:\Users\DevAlice\AppData\Roaming\Electrum",
            "win-crypto-wallets",
            RiskLevel::Forbidden,
            RuleCategory::System,
        ),
    ];

    for &(path, expected_id, expected_risk, expected_cat) in expected_hits {
        let hit = engine
            .match_path(path)
            .unwrap_or_else(|| panic!("expected v2.0 GA rule match for '{path}'"));
        assert_eq!(hit.rule_id, expected_id, "wrong rule for '{path}'");
        assert_eq!(hit.risk_level, expected_risk, "wrong risk for '{path}'");
        assert_eq!(hit.category, expected_cat, "wrong category for '{path}'");
    }

    // 2. Non-destructive / InspectOnly / Manual / High-risk rules must NEVER allow Quarantine.
    let no_quarantine_ids = [
        "ai-huggingface-datasets",
        "ai-lmstudio-backends",
        "ai-sd-webui-models",
        "ai-llamacpp-cache",
        "ai-openwebui-data",
        "ai-ml-pretrained-weights",
        "ai-vscode-insiders-extensions",
        "ai-antigravity-extensions",
        "ai-zed-extensions",
        "ai-cherry-studio-data",
        "dev-rustup-toolchains",
        "dev-go-sdk-versions",
        "dev-jdks-toolchains",
        "dev-unity-editors",
        "dev-unreal-vault-cache",
        "dev-godot-templates",
        "dev-mamba-pkgs",
        "dev-node-version-managers",
        "dev-jetbrains-toolbox-apps",
        "dev-bazel-conan-cache",
        "dev-local-databases",
        "dev-credentials-ssh-gpg",
        "office-password-managers",
        "win-crypto-wallets",
    ];
    for id in no_quarantine_ids {
        let def = &rule_set.get(id).unwrap().definition;
        assert_ne!(
            def.risk_level,
            RiskLevel::Safe,
            "high-risk/asset rule '{id}' must never be Safe"
        );
        assert!(
            !def.actions
                .iter()
                .any(|a| matches!(a, RuleAction::Quarantine { .. })),
            "high-risk/asset rule '{id}' must never declare Quarantine"
        );
    }

    // Native-move-only high-risk rules (DBs, IDE/Editor installs, Node shims, Mamba hardlinks)
    // must ALSO never allow Junction Migrate.
    for id in [
        "dev-unity-editors",
        "dev-node-version-managers",
        "dev-jetbrains-toolbox-apps",
        "dev-local-databases",
        "dev-mamba-pkgs",
    ] {
        let def = &rule_set.get(id).unwrap().definition;
        assert!(
            !def.actions
                .iter()
                .any(|a| matches!(a, RuleAction::Migrate { .. })),
            "native-move-only rule '{id}' must never declare Junction Migrate"
        );
        assert!(matches!(
            def.actions.first(),
            Some(RuleAction::NativeMove { .. })
        ));
    }

    // Explicit Forbidden credential/vault/wallet rules must have empty actions: [].
    for id in [
        "dev-credentials-ssh-gpg",
        "office-password-managers",
        "win-crypto-wallets",
    ] {
        let def = &rule_set.get(id).unwrap().definition;
        assert_eq!(def.risk_level, RiskLevel::Forbidden);
        assert!(
            def.actions.is_empty(),
            "forbidden sensitive asset rule '{id}' must declare actions: []"
        );
    }

    // 3. STRICT NEGATIVE GUARDRAILS: user source code, project files, SSH/GPG/cloud keys,
    //    databases, crypto wallets, password managers, personal documents, and app configs
    //    must NEVER match any Safe or Quarantine-capable rule.
    let must_never_be_safe_or_quarantinable = [
        // User source code & project repositories
        r"C:\Users\DevAlice\Projects\diskpulse\src\main.rs",
        r"C:\Users\DevAlice\Projects\diskpulse\.git\HEAD",
        r"C:\Users\DevAlice\Projects\diskpulse\Cargo.toml",
        r"C:\Users\DevAlice\Projects\webapp\.env",
        r"C:\Users\DevAlice\Projects\webapp\.env.local",
        r"C:\Users\DevAlice\Projects\unity-game\Assets\Player.cs",
        r"C:\Users\DevAlice\Projects\unity-game\ProjectSettings\ProjectSettings.asset",
        r"C:\Users\DevAlice\Projects\unreal-game\Content\Maps\Main.umap",
        r"C:\Users\DevAlice\Projects\unreal-game\Source\Game.cpp",
        r"C:\Users\DevAlice\Projects\ml-train\wandb\run-20261226\model.pt",
        r"C:\Users\DevAlice\Projects\ml-train\notebooks\experiment.ipynb",
        r"C:\Users\DevAlice\Projects\infra\terraform.tfstate",
        // SSH / GPG / Cloud / Docker / K8s / Android / Cargo / Composer secrets & keys
        r"C:\Users\DevAlice\.ssh",
        r"C:\Users\DevAlice\.ssh\id_ed25519",
        r"C:\Users\DevAlice\.ssh\config",
        r"C:\Users\DevAlice\AppData\Roaming\gnupg",
        r"C:\Users\DevAlice\AppData\Roaming\gnupg\private-keys-v1.d",
        r"C:\Users\DevAlice\.gnupg",
        r"C:\Users\DevAlice\.aws",
        r"C:\Users\DevAlice\.aws\credentials",
        r"C:\Users\DevAlice\.kube\config",
        r"C:\Users\DevAlice\.docker\config.json",
        r"C:\Users\DevAlice\.ollama\id_ed25519",
        r"C:\Users\DevAlice\.android\debug.keystore",
        r"C:\Users\DevAlice\.android\adbkey",
        r"C:\Users\DevAlice\.cargo\bin\cargo.exe",
        r"C:\Users\DevAlice\.cargo\config.toml",
        r"C:\Users\DevAlice\.cargo\credentials.toml",
        r"C:\Users\DevAlice\.gradle\gradle.properties",
        r"C:\Users\DevAlice\AppData\Roaming\Composer\auth.json",
        // Crypto wallets & password managers
        r"C:\Users\DevAlice\AppData\Roaming\Electrum",
        r"C:\Users\DevAlice\AppData\Roaming\Electrum\wallets\default_wallet",
        r"C:\Users\DevAlice\AppData\Roaming\Exodus",
        r"C:\Users\DevAlice\AppData\Roaming\Bitcoin",
        r"C:\Users\DevAlice\AppData\Roaming\Ethereum",
        r"C:\Users\DevAlice\AppData\Roaming\Ledger Live",
        r"C:\Users\DevAlice\AppData\Roaming\MetaMask",
        r"C:\Users\DevAlice\AppData\Local\1Password",
        r"C:\Users\DevAlice\AppData\Roaming\Bitwarden",
        r"C:\Users\DevAlice\AppData\Roaming\KeePass",
        r"C:\Users\DevAlice\AppData\Roaming\KeePassXC",
        // Databases & stateful application stores
        r"C:\ProgramData\PostgreSQL",
        r"C:\ProgramData\PostgreSQL\16\data\base",
        r"C:\ProgramData\MySQL",
        r"C:\ProgramData\MongoDB",
        r"C:\Users\DevAlice\AppData\Local\Microsoft\Microsoft SQL Server Local DB",
        r"C:\Users\DevAlice\AppData\Local\Zed\db\0-global",
        r"C:\Users\DevAlice\AppData\Roaming\Zed\settings.json",
        r"C:\Users\DevAlice\AppData\Roaming\CherryStudio\Data",
        r"C:\Users\DevAlice\AppData\Roaming\CherryStudio\Data\cherry.db",
        r"C:\Users\DevAlice\.open-webui\webui.db",
        r"C:\Users\DevAlice\AppData\Roaming\Code - Insiders\User\settings.json",
        r"C:\Users\DevAlice\AppData\Roaming\Code - Insiders\User\globalStorage\state.vscdb",
        r"C:\Users\DevAlice\AppData\Roaming\Postman\Partitions",
        r"C:\Users\DevAlice\AppData\Roaming\Insomnia\insomnia.db",
        r"C:\Users\DevAlice\AppData\Roaming\UnityHub\projects-v1.json",
        r"C:\Users\DevAlice\AppData\Roaming\Godot\editor_settings-4.tres",
        r"C:\Users\DevAlice\.continue\config.yaml",
        r"C:\Users\DevAlice\.continue\sessions",
        r"C:\Users\DevAlice\AppData\Local\opencode\auth.json",
        r"C:\Users\DevAlice\stable-diffusion-webui\outputs",
        r"C:\Users\DevAlice\AppData\Roaming\Blackmagic Design\DaVinci Resolve\Support\Resolve Project Library",
        r"C:\Users\DevAlice\Pictures\Lightroom\Lightroom Catalog.lrcat",
        r"C:\Users\DevAlice\AppData\Roaming\obsidian\obsidian.json",
        r"C:\Users\DevAlice\Documents\ObsidianVault\Architecture.md",
        r"C:\Users\DevAlice\AppData\Roaming\Typora\draftsRecover",
        r"C:\Users\DevAlice\Documents\Contracts\2026-Agreement.docx",
        r"C:\Users\DevAlice\Desktop\tax-return.pdf",
        r"C:\msys64\home\DevAlice\.bashrc",
        r"C:\msys64\etc\pacman.conf",
        r"C:\Users\DevAlice\AppData\Local\Microsoft\Windows\Explorer",
        r"C:\Users\DevAlice\AppData\Local\Microsoft\Windows\Explorer\StartupCache",
        r"C:\Users\DevAlice\AppData\Local\Docker\settings-store.json",
        r"C:\Users\DevAlice\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
        r"C:\NVIDIA\CustomUserFolder",
        r"C:\AMD\CustomUserFolder",
        r"C:\Users\DevAlice\AppData\Roaming\zen\Profiles\abc123.default\logins.json",
    ];

    for path in must_never_be_safe_or_quarantinable {
        if let Some(hit) = engine.match_path(path) {
            assert_ne!(
                hit.risk_level,
                RiskLevel::Safe,
                "NEGATIVE GUARDRAIL VIOLATION: sensitive path '{path}' matched Safe rule '{}'",
                hit.rule_id
            );
            assert!(
                !hit.actions
                    .iter()
                    .any(|a| matches!(a, RuleAction::Quarantine { .. })),
                "NEGATIVE GUARDRAIL VIOLATION: sensitive path '{path}' matched Quarantine-capable rule '{}'",
                hit.rule_id
            );
        }
    }

    // Verify exact Forbidden classification on all explicitly protected credential/wallet roots.
    for forbidden_root in [
        r"C:\Users\DevAlice\.ssh",
        r"C:\Users\DevAlice\AppData\Roaming\gnupg",
        r"C:\Users\DevAlice\.gnupg",
        r"C:\Users\DevAlice\.aws",
        r"C:\Users\DevAlice\AppData\Local\1Password",
        r"C:\Users\DevAlice\AppData\Roaming\Bitwarden",
        r"C:\Users\DevAlice\AppData\Roaming\KeePass",
        r"C:\Users\DevAlice\AppData\Roaming\KeePassXC",
        r"C:\Users\DevAlice\AppData\Roaming\Electrum",
        r"C:\Users\DevAlice\AppData\Roaming\Exodus",
        r"C:\Users\DevAlice\AppData\Roaming\Bitcoin",
        r"C:\Users\DevAlice\AppData\Roaming\Ethereum",
        r"C:\Users\DevAlice\AppData\Roaming\Ledger Live",
        r"C:\Users\DevAlice\AppData\Roaming\MetaMask",
    ] {
        let hit = engine
            .match_path(forbidden_root)
            .unwrap_or_else(|| panic!("expected Forbidden rule on '{forbidden_root}'"));
        assert_eq!(hit.risk_level, RiskLevel::Forbidden);
        assert!(hit.actions.is_empty());
    }

    // Narrowed `dev-go-sdk-versions` (`go1.*` / `go2.*`) must still match real versioned Go SDKs
    // while NEVER matching arbitrary non-Go-SDK project folders under `%USERPROFILE%\sdk\go*`.
    for valid_go_sdk in [
        r"C:\Users\DevAlice\sdk\go1.24.2",
        r"C:\Users\DevAlice\sdk\go2.0.0",
    ] {
        let hit = engine
            .match_path(valid_go_sdk)
            .unwrap_or_else(|| panic!("expected dev-go-sdk-versions on '{valid_go_sdk}'"));
        assert_eq!(hit.rule_id, "dev-go-sdk-versions");
        assert_eq!(hit.risk_level, RiskLevel::Migrate);
    }
    for non_go_sdk in [
        r"C:\Users\DevAlice\sdk\google-cloud-project",
        r"C:\Users\DevAlice\sdk\godot-custom-source",
        r"C:\Users\DevAlice\sdk\go-business",
    ] {
        assert!(
            engine.match_path(non_go_sdk).is_none(),
            "non-Go-SDK directory '{non_go_sdk}' must NEVER match any rule, got {:?}",
            engine.match_path(non_go_sdk)
        );
    }
}
