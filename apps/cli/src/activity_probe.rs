//! Pure read-only host activity anchor probing (`running_processes`, `bound_services`,
//! `env_refs`), Scoop package manager discovery, and external data directory pointer resolution
//! for `diskpulse-cli.exe`.
//!
//! Security & privacy invariants:
//! - Runs strictly under normal interactive user privileges (`asInvoker`), zero UAC, zero shell
//!   subprocesses, zero file-content reads of user documents.
//! - Environment variable scanning strictly filters out secret/credential variable names and only
//!   surfaces local Windows drive paths (`X:\...`).
//! - Windows service inspection uses read-only `HKLM\SYSTEM\CurrentControlSet\Services` registry
//!   enumeration (`KEY_READ`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use core_mft::{DirectoryTree, NodeId};
use core_protocol::normalize_path_for_hash;
use core_rules::{redact_embedded_paths_in_text, EnvContext};
use serde::{Deserialize, Serialize};

use crate::output::redact_path;

/// Known Scoop helper / unpacker dependencies surfaced for user awareness when pruning Scoop apps.
const SCOOP_HELPER_DEP_NAMES: &[&str] = &[
    "7zip",
    "dark",
    "innounp",
    "lessmsi",
    "wixtoolset",
    "aria2",
    "sudo",
    "scoop-search",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcessSnapshot {
    pub pid: u32,
    pub name: String,
    pub executable_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceSnapshot {
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `boot` | `system` | `auto` | `manual` | `disabled` | `unknown`
    pub start_type: String,
    pub image_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    /// Extra path parameters discovered from `ImagePath` (e.g. `-D D:\AppDatas\postgresqlDB`,
    /// `--dbpath ...`) or `Parameters\Application` / `Parameters\AppDirectory`.
    #[serde(default)]
    pub referenced_paths: Vec<(String, String)>, // (path, label e.g. "-D" / "AppDirectory")
}

/// Captures a single reusable read-only snapshot of host processes, Windows services, and
/// non-sensitive path environment variables (also injectable via `CliRuntimeOverrides` in tests).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostActivitySnapshot {
    pub processes: Vec<RunningProcessSnapshot>,
    pub services: Vec<WindowsServiceSnapshot>,
    pub env_vars: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcessAnchorDto {
    pub pid: u32,
    pub name: String,
    pub executable_path: String,
    /// `exact` | `inside_target`
    pub match_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundServiceAnchorDto {
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub start_type: String,
    pub image_path: String,
    /// `executable` | `data_dir_arg` | `parameters`
    pub matched_via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRefAnchorDto {
    pub var_name: String,
    pub value: String,
    /// `exact` | `inside_target` | `covers_target` | `path_entry`
    pub match_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityAnchorsDto {
    pub has_active_anchors: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub running_processes: Vec<RunningProcessAnchorDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_services: Vec<BoundServiceAnchorDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_refs: Vec<EnvRefAnchorDto>,
}

impl ActivityAnchorsDto {
    pub fn is_empty(&self) -> bool {
        self.running_processes.is_empty()
            && self.bound_services.is_empty()
            && self.env_refs.is_empty()
    }
}

/// Returns `true` when an environment variable name may hold secrets/credentials and must never
/// be surfaced in CLI output.
pub fn is_sensitive_env_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "COOKIE",
        "BEARER",
        "PRIVATE",
        "SIGNING",
        "SESSION",
        "CERT",
        "PROXY",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn is_windows_abs_drive_path(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_path_same_or_under(child_norm: &str, ancestor_norm: &str) -> bool {
    child_norm == ancestor_norm
        || (child_norm.len() > ancestor_norm.len()
            && child_norm.starts_with(ancestor_norm)
            && child_norm.as_bytes()[ancestor_norm.len()] == b'\\')
}

/// Collects a pure read-only snapshot of local running processes, registered Windows services,
/// and non-sensitive local path environment variables.
pub fn collect_host_activity_snapshot(env: &EnvContext) -> HostActivitySnapshot {
    let mut env_vars = BTreeMap::new();
    // Collect process env vars (non-sensitive path-like values + PATH) overlaid by `EnvContext`.
    for (k, v) in std::env::vars() {
        if is_sensitive_env_var_name(&k) {
            continue;
        }
        if k.eq_ignore_ascii_case("PATH") || is_windows_abs_drive_path(&v) {
            env_vars.insert(k.to_ascii_uppercase(), v);
        }
    }
    for (k, v) in env.vars() {
        if is_sensitive_env_var_name(k) {
            continue;
        }
        if k.eq_ignore_ascii_case("PATH") || is_windows_abs_drive_path(v) {
            env_vars.insert(k.to_ascii_uppercase(), v.clone());
        }
    }

    HostActivitySnapshot {
        processes: collect_running_processes_os(),
        services: collect_windows_services_os(),
        env_vars,
    }
}

/// Evaluates active anchors (`running_processes`, `bound_services`, `env_refs`) for `target_path`
/// against a pre-collected [`HostActivitySnapshot`].
pub fn match_activity_anchors_for_path(
    target_path: &str,
    snapshot: &HostActivitySnapshot,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> ActivityAnchorsDto {
    let target_norm = normalize_path_for_hash(target_path);
    if target_norm.is_empty() || target_norm.len() <= 2 {
        return ActivityAnchorsDto {
            has_active_anchors: false,
            running_processes: Vec::new(),
            bound_services: Vec::new(),
            env_refs: Vec::new(),
        };
    }

    let maybe_redact_p = |raw: &str| {
        if redact {
            redact_path(raw, env, user_profile)
        } else {
            raw.to_string()
        }
    };

    let mut running_processes = Vec::new();
    let mut seen_pids = HashSet::new();
    for proc in &snapshot.processes {
        let exe_norm = normalize_path_for_hash(&proc.executable_path);
        if exe_norm.is_empty() {
            continue;
        }
        if (exe_norm == target_norm || is_path_same_or_under(&exe_norm, &target_norm))
            && seen_pids.insert(proc.pid)
        {
            running_processes.push(RunningProcessAnchorDto {
                pid: proc.pid,
                name: proc.name.clone(),
                executable_path: maybe_redact_p(&proc.executable_path),
                match_kind: if exe_norm == target_norm {
                    "exact".to_string()
                } else {
                    "inside_target".to_string()
                },
            });
        }
    }
    running_processes.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.pid.cmp(&b.pid)));

    let mut bound_services = Vec::new();
    let mut seen_services = HashSet::new();
    for svc in &snapshot.services {
        let mut matched_via: Option<&'static str> = None;
        if let Some(ref exe) = svc.executable_path {
            let exe_norm = normalize_path_for_hash(exe);
            if !exe_norm.is_empty()
                && (is_path_same_or_under(&exe_norm, &target_norm)
                    || is_path_same_or_under(&target_norm, &exe_norm))
            {
                matched_via = Some("executable");
            }
        }
        if matched_via.is_none() {
            for (ref_path, label) in &svc.referenced_paths {
                let ref_norm = normalize_path_for_hash(ref_path);
                if !ref_norm.is_empty()
                    && (is_path_same_or_under(&ref_norm, &target_norm)
                        || is_path_same_or_under(&target_norm, &ref_norm))
                {
                    matched_via = Some(if label.starts_with("param:") {
                        "parameters"
                    } else {
                        "data_dir_arg"
                    });
                    break;
                }
            }
        }
        if let Some(via) = matched_via {
            if seen_services.insert(svc.service_name.to_ascii_lowercase()) {
                let image_display = if redact {
                    redact_embedded_paths_in_text(&svc.image_path, env)
                } else {
                    svc.image_path.clone()
                };
                bound_services.push(BoundServiceAnchorDto {
                    service_name: svc.service_name.clone(),
                    display_name: svc.display_name.clone(),
                    start_type: svc.start_type.clone(),
                    image_path: image_display,
                    matched_via: via.to_string(),
                });
            }
        }
    }
    bound_services.sort_by(|a, b| a.service_name.cmp(&b.service_name));

    let mut env_refs = Vec::new();
    let mut seen_env = HashSet::new();
    // Skip generic OS root env vars that match nearly every path on C:
    const SKIP_GENERIC_ENV_VARS: &[&str] = &[
        "SYSTEMDRIVE",
        "HOMEDRIVE",
        "SYSTEMROOT",
        "WINDIR",
        "USERPROFILE",
        "HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "PROGRAMDATA",
        "PUBLIC",
        "ALLUSERSPROFILE",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432",
        "TEMP",
        "TMP",
        "COMSPEC",
        "PSMODULEPATH",
        "PATHEXT",
    ];
    for (var_name, raw_val) in &snapshot.env_vars {
        if is_sensitive_env_var_name(var_name) {
            continue;
        }
        if var_name.eq_ignore_ascii_case("PATH") {
            for part in raw_val.split(';') {
                let cleaned = part.trim().trim_matches('"');
                if !is_windows_abs_drive_path(cleaned) {
                    continue;
                }
                let pnorm = normalize_path_for_hash(cleaned);
                if pnorm.len() <= 3 {
                    continue;
                }
                if is_path_same_or_under(&pnorm, &target_norm) {
                    let key = format!("PATH:{pnorm}");
                    if seen_env.insert(key) {
                        env_refs.push(EnvRefAnchorDto {
                            var_name: "PATH".to_string(),
                            value: maybe_redact_p(cleaned),
                            match_kind: "path_entry".to_string(),
                        });
                    }
                }
            }
            continue;
        }
        if SKIP_GENERIC_ENV_VARS
            .iter()
            .any(|g| g.eq_ignore_ascii_case(var_name))
        {
            continue;
        }
        let cleaned = raw_val.trim().trim_matches('"');
        if !is_windows_abs_drive_path(cleaned) {
            continue;
        }
        let vnorm = normalize_path_for_hash(cleaned);
        if vnorm.len() <= 3 {
            continue;
        }
        let match_kind = if vnorm == target_norm {
            Some("exact")
        } else if is_path_same_or_under(&vnorm, &target_norm) {
            Some("inside_target")
        } else if is_path_same_or_under(&target_norm, &vnorm) {
            Some("covers_target")
        } else {
            None
        };
        if let Some(mk) = match_kind {
            let key = format!("{var_name}:{vnorm}");
            if seen_env.insert(key) {
                env_refs.push(EnvRefAnchorDto {
                    var_name: var_name.clone(),
                    value: maybe_redact_p(cleaned),
                    match_kind: mk.to_string(),
                });
            }
        }
    }
    env_refs.sort_by(|a, b| {
        a.var_name
            .cmp(&b.var_name)
            .then_with(|| a.value.cmp(&b.value))
    });

    let has_active_anchors =
        !running_processes.is_empty() || !bound_services.is_empty() || !env_refs.is_empty();
    ActivityAnchorsDto {
        has_active_anchors,
        running_processes,
        bound_services,
        env_refs,
    }
}

// ============================================================================
// Scoop Package Manager Adapter & External Data Pointer Resolver
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoopOrphanPersistDto {
    pub app_name: String,
    pub path: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoopFailedInstallDto {
    pub app_name: String,
    pub path: String,
    pub allocated_bytes: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoopDiagnosticsDto {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scoop_roots: Vec<String>,
    pub installed_apps_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphan_persist_dirs: Vec<ScoopOrphanPersistDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_installs: Vec<ScoopFailedInstallDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub helper_deps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredScoopApp {
    pub app_name: String,
    pub display_name: String,
    pub version: Option<String>,
    pub bucket: Option<String>,
    pub app_dir_node: NodeId,
    pub app_dir_path: String,
    pub persist_dir_node: Option<NodeId>,
    pub persist_dir_path: Option<String>,
    pub is_helper_dep: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScoopDiscoveryResult {
    pub apps: Vec<DiscoveredScoopApp>,
    pub diagnostics: ScoopDiagnosticsDto,
}

fn read_json_object_small(path: &Path) -> Option<serde_json::Value> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 512 * 1024 {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<serde_json::Value>(&raw).ok()
}

/// Discovers Scoop roots, installed apps (`apps\<app>` + `persist\<app>`), failed installs
/// (missing `current`), orphan persist dirs, and Scoop unpacker helper dependencies directly from
/// `tree` + optional live `manifest.json`/`install.json` metadata.
pub fn discover_scoop_in_tree(tree: &DirectoryTree, env: &EnvContext) -> ScoopDiscoveryResult {
    let mut candidate_roots: Vec<NodeId> = Vec::new();
    let mut seen_root_norms: HashSet<String> = HashSet::new();

    let mut try_add_root_path = |raw: &str| {
        if let Some(nid) = tree.find_by_path(raw) {
            if let Some(node) = tree.get(nid) {
                if node.is_dir {
                    let has_apps = tree.children(nid).any(|c| {
                        tree.get(c)
                            .is_some_and(|cn| cn.is_dir && cn.name.eq_ignore_ascii_case("apps"))
                    });
                    if has_apps {
                        let norm = normalize_path_for_hash(&tree.full_path(nid));
                        if seen_root_norms.insert(norm) {
                            candidate_roots.push(nid);
                        }
                    }
                }
            }
        }
    };

    for var in ["SCOOP", "SCOOP_GLOBAL"] {
        if let Some(val) = env.get(var) {
            try_add_root_path(val);
        }
    }
    if let Some(profile) = env.get("USERPROFILE") {
        try_add_root_path(&format!(r"{profile}\scoop"));
    }

    // Also scan depth 1..=2 directories in `tree` named `scoop` containing an `apps` subdir
    // (covers custom non-system volume layouts like `D:\Scoop`, `D:\Tools\Scoop`).
    let mut search_stack: Vec<(NodeId, usize)> = vec![(NodeId::ROOT, 0)];
    while let Some((nid, depth)) = search_stack.pop() {
        if depth >= 3 {
            continue;
        }
        for cid in tree.children(nid) {
            let Some(child) = tree.get(cid) else {
                continue;
            };
            if !child.is_dir || child.is_meta || child.is_name_surrogate_reparse() {
                continue;
            }
            if child.name.eq_ignore_ascii_case("scoop") {
                let has_apps = tree.children(cid).any(|gc| {
                    tree.get(gc)
                        .is_some_and(|gn| gn.is_dir && gn.name.eq_ignore_ascii_case("apps"))
                });
                if has_apps {
                    let norm = normalize_path_for_hash(&tree.full_path(cid));
                    if seen_root_norms.insert(norm) {
                        candidate_roots.push(cid);
                    }
                    continue;
                }
            }
            search_stack.push((cid, depth + 1));
        }
    }

    let mut result = ScoopDiscoveryResult::default();
    if candidate_roots.is_empty() {
        return result;
    }

    for root_id in candidate_roots {
        let root_path = tree.full_path(root_id);
        result.diagnostics.scoop_roots.push(root_path.clone());

        let apps_dir_id = tree.children(root_id).find(|&c| {
            tree.get(c)
                .is_some_and(|n| n.is_dir && n.name.eq_ignore_ascii_case("apps"))
        });
        let persist_dir_id = tree.children(root_id).find(|&c| {
            tree.get(c)
                .is_some_and(|n| n.is_dir && n.name.eq_ignore_ascii_case("persist"))
        });

        let mut persist_by_name: HashMap<String, (NodeId, String)> = HashMap::new();
        if let Some(pid) = persist_dir_id {
            for pcid in tree.children(pid) {
                if let Some(pnode) = tree.get(pcid) {
                    if pnode.is_dir && !pnode.is_meta {
                        persist_by_name.insert(
                            pnode.name.to_ascii_lowercase(),
                            (pcid, tree.full_path(pcid)),
                        );
                    }
                }
            }
        }

        let mut installed_app_names: HashSet<String> = HashSet::new();
        if let Some(aid) = apps_dir_id {
            for app_id in tree.children(aid) {
                let Some(app_node) = tree.get(app_id) else {
                    continue;
                };
                if !app_node.is_dir || app_node.is_meta {
                    continue;
                }
                let app_name = app_node.name.clone();
                let app_lower = app_name.to_ascii_lowercase();
                if app_lower == "scoop" {
                    installed_app_names.insert(app_lower);
                    continue;
                }
                let app_path = tree.full_path(app_id);

                // Check whether `current` exists (either in tree as dir/junction OR on live disk).
                let has_current_in_tree = tree.children(app_id).any(|c| {
                    tree.get(c)
                        .is_some_and(|n| n.name.eq_ignore_ascii_case("current"))
                });
                let current_disk_path = Path::new(&app_path).join("current");
                let has_current_on_disk = fs::symlink_metadata(&current_disk_path).is_ok();

                // Also locate a version subdirectory in case `current` is a junction skipped in tree.
                let mut version_children: Vec<NodeId> = tree
                    .children(app_id)
                    .filter(|&c| {
                        tree.get(c).is_some_and(|n| {
                            n.is_dir
                                && !n.is_meta
                                && !n.name.eq_ignore_ascii_case("current")
                                && !n.name.starts_with('.')
                        })
                    })
                    .collect();
                version_children.sort_by_key(|&c| {
                    std::cmp::Reverse(tree.get(c).map_or(0, |n| n.allocated_bytes))
                });

                let mut version: Option<String> = None;
                let mut bucket: Option<String> = None;
                let mut manifest_found = false;

                // Read lightweight Scoop manifest.json / install.json if present on live disk.
                let probe_dir = if has_current_on_disk {
                    Some(current_disk_path.clone())
                } else {
                    version_children
                        .first()
                        .map(|&vid| PathBuf::from(tree.full_path(vid)))
                };
                if let Some(ref pdir) = probe_dir {
                    if let Some(manifest) = read_json_object_small(&pdir.join("manifest.json")) {
                        manifest_found = true;
                        version = manifest
                            .get("version")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                    }
                    if let Some(install) = read_json_object_small(&pdir.join("install.json")) {
                        bucket = install
                            .get("bucket")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                    }
                }

                // A Scoop app directory without `current` (both in tree and on disk) is a failed/
                // broken installation residue (e.g. aborted download/extraction).
                let is_failed = !has_current_in_tree && !has_current_on_disk && !manifest_found;
                if is_failed {
                    result
                        .diagnostics
                        .failed_installs
                        .push(ScoopFailedInstallDto {
                            app_name: app_name.clone(),
                            path: app_path,
                            allocated_bytes: app_node.allocated_bytes,
                            reason: "缺少 current 激活链接或 manifest.json，疑似安装中断/失败残留"
                                .to_string(),
                        });
                    continue;
                }

                installed_app_names.insert(app_lower.clone());
                let is_helper_dep = SCOOP_HELPER_DEP_NAMES
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&app_lower));
                if is_helper_dep && !result.diagnostics.helper_deps.contains(&app_name) {
                    result.diagnostics.helper_deps.push(app_name.clone());
                }

                let persist_entry = persist_by_name.get(&app_lower).cloned();
                let display_name = match &version {
                    Some(v) => format!("{app_name} (Scoop {v})"),
                    None => format!("{app_name} (Scoop)"),
                };

                result.apps.push(DiscoveredScoopApp {
                    app_name,
                    display_name,
                    version,
                    bucket,
                    app_dir_node: app_id,
                    app_dir_path: app_path,
                    persist_dir_node: persist_entry.as_ref().map(|(id, _)| *id),
                    persist_dir_path: persist_entry.map(|(_, p)| p),
                    is_helper_dep,
                });
            }
        }

        // Any directory inside `scoop\persist\<app>` with no matching installed app is an orphan!
        for (persist_lower, (pnid, ppath)) in persist_by_name {
            if installed_app_names.contains(&persist_lower) {
                continue;
            }
            let Some(pnode) = tree.get(pnid) else {
                continue;
            };
            result
                .diagnostics
                .orphan_persist_dirs
                .push(ScoopOrphanPersistDto {
                    app_name: pnode.name.clone(),
                    path: ppath,
                    allocated_bytes: pnode.allocated_bytes,
                    logical_bytes: pnode.logical_bytes,
                    file_count: pnode.file_count,
                });
        }
    }

    result.diagnostics.installed_apps_count = result.apps.len();
    result.diagnostics.orphan_persist_dirs.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
    result.diagnostics.failed_installs.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
    result.diagnostics.helper_deps.sort();
    result
}

/// External data directory pointer discovered via environment variables or Windows service
/// command-line arguments (e.g. `OLLAMA_MODELS`, `ANDROID_HOME`, PostgreSQL `-D <data_dir>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalDataPointer {
    /// Keywords matched case-insensitively against software display_name / software_id / exe path.
    pub software_keywords: Vec<String>,
    /// Optional service executable path to match directly against an entity's `install_dirs`.
    pub anchor_executable: Option<String>,
    /// Target external data directory path.
    pub data_dir: String,
    /// Human-readable source label (e.g. `"env:OLLAMA_MODELS"` or `"service:postgresql-x64-18 (-D)"`).
    pub source_label: String,
}

/// Discovers external software data directory pointers from well-known environment variables and
/// registered Windows service parameters (`-D`, `--dbpath`, `--datadir`, `--pgdata`).
pub fn discover_external_data_pointers(
    snapshot: &HostActivitySnapshot,
) -> Vec<ExternalDataPointer> {
    let mut pointers = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    const ENV_POINTER_RULES: &[(&str, &[&str])] = &[
        ("OLLAMA_MODELS", &["ollama"]),
        ("ANDROID_HOME", &["android", "androidstudio"]),
        ("ANDROID_SDK_ROOT", &["android", "androidstudio"]),
        ("ANDROID_AVD_HOME", &["android", "androidstudio"]),
        ("GOBIN", &["go", "golang"]),
        ("GOCACHE", &["go", "golang"]),
        ("GOMODCACHE", &["go", "golang"]),
        ("GOPATH", &["go", "golang"]),
        (
            "JAVA_HOME",
            &["java", "jdk", "openjdk", "temurin", "zulu", "corretto"],
        ),
        ("UV_CACHE_DIR", &["uv"]),
        ("UV_TOOL_DIR", &["uv"]),
        ("UV_PYTHON_INSTALL_DIR", &["uv"]),
        ("PLAYWRIGHT_BROWSERS_PATH", &["playwright"]),
        ("HF_HOME", &["huggingface"]),
        ("HUGGINGFACE_HUB_CACHE", &["huggingface"]),
        ("CARGO_HOME", &["rust", "rustup", "cargo"]),
        ("RUSTUP_HOME", &["rust", "rustup"]),
        ("GRADLE_USER_HOME", &["gradle", "android"]),
        ("PGDATA", &["postgresql", "postgres"]),
        ("NPM_CONFIG_CACHE", &["nodejs", "node.js", "npm"]),
        ("PNPM_HOME", &["pnpm"]),
    ];

    for &(var_name, keywords) in ENV_POINTER_RULES {
        if let Some(val) = snapshot.env_vars.get(var_name) {
            let cleaned = val.trim().trim_matches('"');
            if is_windows_abs_drive_path(cleaned) {
                let norm = normalize_path_for_hash(cleaned);
                if norm.len() > 3 && seen.insert((var_name.to_string(), norm)) {
                    pointers.push(ExternalDataPointer {
                        software_keywords: keywords.iter().map(|s| (*s).to_string()).collect(),
                        anchor_executable: None,
                        data_dir: cleaned.to_string(),
                        source_label: format!("env:{var_name}"),
                    });
                }
            }
        }
    }

    // Windows service data-directory arguments (PostgreSQL `-D`, MongoDB `--dbpath`, MySQL `--datadir`, etc.)
    for svc in &snapshot.services {
        for (ref_path, label) in &svc.referenced_paths {
            let norm = normalize_path_for_hash(ref_path);
            if norm.len() <= 3 {
                continue;
            }
            if !seen.insert((svc.service_name.to_ascii_lowercase(), norm)) {
                continue;
            }
            let mut kws = vec![svc.service_name.to_ascii_lowercase()];
            if let Some(ref dn) = svc.display_name {
                kws.push(dn.to_ascii_lowercase());
            }
            if svc.service_name.to_ascii_lowercase().contains("postgres") {
                kws.push("postgresql".to_string());
            } else if svc.service_name.to_ascii_lowercase().contains("mongo") {
                kws.push("mongodb".to_string());
            } else if svc.service_name.to_ascii_lowercase().contains("mysql") {
                kws.push("mysql".to_string());
            } else if svc.service_name.to_ascii_lowercase().contains("mariadb") {
                kws.push("mariadb".to_string());
            }
            pointers.push(ExternalDataPointer {
                software_keywords: kws,
                anchor_executable: svc.executable_path.clone(),
                data_dir: ref_path.clone(),
                source_label: format!("service:{} ({})", svc.service_name, label),
            });
        }
    }

    pointers
}

/// Expands `%VAR%` environment placeholders (case-insensitively) using `lookup` so Windows
/// `REG_EXPAND_SZ` service `ImagePath` entries (e.g. `%ProgramFiles%\PostgreSQL\18\bin\pg_ctl.exe`)
/// resolve to concrete local drive paths before command-line parsing.
pub fn expand_windows_env_vars_with<F>(raw: &str, mut lookup: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() && !var_name.contains(['\\', '/', ' ', '"']) {
                if let Some(val) = lookup(var_name) {
                    out.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            out.push('%');
            out.push_str(var_name);
            out.push('%');
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn expand_windows_env_vars_os(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let process_env: HashMap<String, String> = std::env::vars()
        .map(|(k, v)| (k.to_ascii_uppercase(), v))
        .collect();
    expand_windows_env_vars_with(raw, |name| {
        process_env.get(&name.to_ascii_uppercase()).cloned()
    })
}

/// Extracts an unquoted Windows executable path (which may contain spaces, e.g.
/// `C:\Program Files\My App\svc.exe -D D:\Data`) along with the trailing argument slice.
fn split_unquoted_windows_exe(trimmed: &str) -> Option<(String, &str)> {
    if !is_windows_abs_drive_path(trimmed) || trimmed.starts_with('"') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    const EXE_EXTS: &[&str] = &[".exe", ".com", ".bat", ".cmd", ".msc", ".sys"];
    let mut best_end: Option<usize> = None;
    for ext in EXE_EXTS {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(ext) {
            let end = search_from + pos + ext.len();
            let boundary_ok = end == trimmed.len() || trimmed.as_bytes()[end].is_ascii_whitespace();
            if boundary_ok {
                best_end = Some(best_end.map_or(end, |prev| prev.min(end)));
                break;
            }
            search_from = end;
        }
    }
    let end = best_end?;
    let exe = trimmed[..end].trim().to_string();
    let rest = trimmed[end..].trim_start();
    Some((exe, rest))
}

/// Parses an executable path and any referenced local absolute data directory arguments from a
/// Windows service `ImagePath` command line (e.g. `"D:\Apps\pg\bin\pg_ctl.exe" runservice -N "pg" -D "D:\AppDatas\postgresqlDB"`
/// or unquoted `C:\Program Files\My App\svc.exe --datadir D:\Data`).
pub fn parse_service_command_line(image_path: &str) -> (Option<String>, Vec<(String, String)>) {
    let trimmed = image_path.trim();
    let (executable, arg_tokens): (Option<String>, Vec<String>) =
        if let Some((exe, rest)) = split_unquoted_windows_exe(trimmed) {
            (Some(exe), split_windows_cmdline(rest))
        } else {
            let mut tokens = split_windows_cmdline(trimmed);
            if tokens.is_empty() {
                (None, Vec::new())
            } else {
                let first = tokens.remove(0);
                let exe = Some(first.trim().trim_matches('"').to_string())
                    .filter(|s| is_windows_abs_drive_path(s));
                (exe, tokens)
            }
        };

    let mut refs: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_ref = |raw: &str, label: &str| {
        let cleaned = raw.trim().trim_matches('"');
        if is_windows_abs_drive_path(cleaned) {
            let norm = normalize_path_for_hash(cleaned);
            if norm.len() > 3 && seen.insert(norm) {
                refs.push((cleaned.to_string(), label.to_string()));
            }
        }
    };

    let mut i = 0usize;
    while i < arg_tokens.len() {
        let tok = arg_tokens[i].as_str();
        let lower = tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-d" | "--pgdata" | "--dbpath" | "--datadir" | "--data-dir" | "-f" | "--config"
        ) {
            if let Some(next) = arg_tokens.get(i + 1) {
                push_ref(next, tok);
                i += 2;
                continue;
            }
        } else if let Some((flag, val)) = tok.split_once('=') {
            let fl = flag.to_ascii_lowercase();
            if matches!(
                fl.as_str(),
                "--pgdata"
                    | "--dbpath"
                    | "--datadir"
                    | "--data-dir"
                    | "--defaults-file"
                    | "--config"
                    | "-d"
            ) || is_windows_abs_drive_path(val)
            {
                push_ref(val, flag);
            }
        } else if is_windows_abs_drive_path(tok) {
            push_ref(tok, "arg");
        }
        i += 1;
    }

    (executable, refs)
}

fn split_windows_cmdline(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ============================================================================
// Windows Read-Only OS Collectors (Zero Elevation, Zero Shell Subprocess)
// ============================================================================

#[cfg(windows)]
fn collect_running_processes_os() -> Vec<RunningProcessSnapshot> {
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut out = Vec::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return out;
    };
    if snap == INVALID_HANDLE_VALUE {
        return out;
    }

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut ok = unsafe { Process32FirstW(snap, &mut entry) }.is_ok();
    let mut path_buf = vec![0u16; 1024];

    while ok {
        let pid = entry.th32ProcessID;
        if pid != 0 {
            let name_end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);

            if let Ok(proc_h) =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            {
                let mut len = path_buf.len() as u32;
                let queried = unsafe {
                    QueryFullProcessImageNameW(
                        proc_h,
                        PROCESS_NAME_WIN32,
                        windows::core::PWSTR(path_buf.as_mut_ptr()),
                        &mut len,
                    )
                };
                unsafe {
                    let _ = CloseHandle(proc_h);
                }
                if queried.is_ok() && len > 0 {
                    let exe_path = String::from_utf16_lossy(&path_buf[..len as usize]);
                    out.push(RunningProcessSnapshot {
                        pid,
                        name,
                        executable_path: exe_path,
                    });
                }
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry) }.is_ok();
    }

    unsafe {
        let _ = CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
fn collect_running_processes_os() -> Vec<RunningProcessSnapshot> {
    Vec::new()
}

#[cfg(windows)]
fn collect_windows_services_os() -> Vec<WindowsServiceSnapshot> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    struct OwnedKey(HKEY);
    impl Drop for OwnedKey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
        let wide_name = to_wide(value_name);
        let mut kind = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS || size == 0 || size > 64 * 1024 {
            return None;
        }
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let status2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status2 != ERROR_SUCCESS {
            return None;
        }
        let words: Vec<u16> = buf[..size as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let end = words.iter().position(|&w| w == 0).unwrap_or(words.len());
        let raw = String::from_utf16_lossy(&words[..end]).trim().to_string();
        if raw.is_empty() {
            None
        } else if kind == REG_EXPAND_SZ {
            Some(expand_windows_env_vars_os(&raw))
        } else {
            Some(raw)
        }
    }

    fn read_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
        let wide_name = to_wide(value_name);
        let mut kind = REG_VALUE_TYPE(0);
        let mut data = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut kind),
                Some((&mut data as *mut u32).cast::<u8>()),
                Some(&mut size),
            )
        };
        if status == ERROR_SUCCESS && kind == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    let mut out = Vec::new();
    let services_root = to_wide(r"SYSTEM\CurrentControlSet\Services");
    let mut root_h = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(services_root.as_ptr()),
            Some(0),
            KEY_READ,
            &mut root_h,
        )
    } != ERROR_SUCCESS
    {
        return out;
    }
    let root_key = OwnedKey(root_h);

    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 512];
    loop {
        let mut name_len = name_buf.len() as u32;
        let st = unsafe {
            RegEnumKeyExW(
                root_key.0,
                idx,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        idx = idx.saturating_add(1);
        if st == ERROR_NO_MORE_ITEMS {
            break;
        }
        if st != ERROR_SUCCESS || st == ERROR_MORE_DATA {
            continue;
        }
        let safe_len = (name_len as usize).min(name_buf.len());
        let service_name = String::from_utf16_lossy(&name_buf[..safe_len]);
        let wide_sub = to_wide(&service_name);
        let mut sub_h = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                root_key.0,
                PCWSTR(wide_sub.as_ptr()),
                Some(0),
                KEY_READ,
                &mut sub_h,
            )
        } != ERROR_SUCCESS
        {
            continue;
        }
        let sub_key = OwnedKey(sub_h);

        let Some(image_path) = read_reg_string(sub_key.0, "ImagePath") else {
            continue;
        };
        // Skip kernel drivers (`\SystemRoot\System32\drivers\...`) without drive letters unless
        // they have custom drive-rooted paths or Parameters bindings.
        let display_name =
            read_reg_string(sub_key.0, "DisplayName").filter(|s| !s.starts_with('@'));
        let start_type = match read_reg_dword(sub_key.0, "Start") {
            Some(0) => "boot",
            Some(1) => "system",
            Some(2) => "auto",
            Some(3) => "manual",
            Some(4) => "disabled",
            _ => "unknown",
        }
        .to_string();

        let (executable_path, mut referenced_paths) = parse_service_command_line(&image_path);

        // Also inspect `<Service>\Parameters` (used by NSSM, WinSW, custom service wrappers).
        let wide_params = to_wide("Parameters");
        let mut params_h = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                sub_key.0,
                PCWSTR(wide_params.as_ptr()),
                Some(0),
                KEY_READ,
                &mut params_h,
            )
        } == ERROR_SUCCESS
        {
            let params_key = OwnedKey(params_h);
            for field in [
                "Application",
                "AppDirectory",
                "AppParameters",
                "WorkingDirectory",
            ] {
                if let Some(val) = read_reg_string(params_key.0, field) {
                    if is_windows_abs_drive_path(&val) {
                        referenced_paths.push((val, format!("param:{field}")));
                    } else {
                        let (p_exe, p_refs) = parse_service_command_line(&val);
                        if let Some(pe) = p_exe {
                            referenced_paths.push((pe, format!("param:{field}")));
                        }
                        for (rp, _) in p_refs {
                            referenced_paths.push((rp, format!("param:{field}")));
                        }
                    }
                }
            }
        }

        if executable_path.is_some() || !referenced_paths.is_empty() {
            out.push(WindowsServiceSnapshot {
                service_name,
                display_name,
                start_type,
                image_path,
                executable_path,
                referenced_paths,
            });
        }
    }

    out
}

#[cfg(not(windows))]
fn collect_windows_services_os() -> Vec<WindowsServiceSnapshot> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::{expand_windows_env_vars_with, parse_service_command_line};

    #[test]
    fn expands_reg_expand_sz_placeholders_case_insensitively() {
        let expanded = expand_windows_env_vars_with(
            r#"%ProgramFiles%\PostgreSQL\18\bin\pg_ctl.exe runservice -D "%ProgramData%\pgdata""#,
            |var| match var.to_ascii_uppercase().as_str() {
                "PROGRAMFILES" => Some(r"C:\Program Files".to_string()),
                "PROGRAMDATA" => Some(r"C:\ProgramData".to_string()),
                _ => None,
            },
        );
        assert_eq!(
            expanded,
            r#"C:\Program Files\PostgreSQL\18\bin\pg_ctl.exe runservice -D "C:\ProgramData\pgdata""#
        );

        let (exe, refs) = parse_service_command_line(&expanded);
        assert_eq!(
            exe.as_deref(),
            Some(r"C:\Program Files\PostgreSQL\18\bin\pg_ctl.exe")
        );
        assert!(
            refs.iter()
                .any(|(p, flag)| p == r"C:\ProgramData\pgdata" && flag == "-D"),
            "expected -D data dir arg, got: {refs:?}"
        );
    }

    #[test]
    fn parses_unquoted_space_containing_service_image_path() {
        let cmd = r"C:\Program Files\My Vendor App\bin\worker_svc.exe --datadir=D:\AppData\MyVendor -f D:\AppData\cfg.ini";
        let (exe, refs) = parse_service_command_line(cmd);
        assert_eq!(
            exe.as_deref(),
            Some(r"C:\Program Files\My Vendor App\bin\worker_svc.exe")
        );
        assert!(refs
            .iter()
            .any(|(p, flag)| p == r"D:\AppData\MyVendor" && flag == "--datadir"));
        assert!(refs
            .iter()
            .any(|(p, flag)| p == r"D:\AppData\cfg.ini" && flag == "-f"));
    }
}
