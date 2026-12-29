use core_mft::{
    decode_tree_binary, DirectoryTree, NodeId, TreeNode, TreeStats, BINARY_TREE_V1_MAGIC,
    BINARY_TREE_V1_VERSION, FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT,
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WOF,
};
use core_protocol::ScanMode;
use core_rules::{
    discover_dormant_artifacts, ActivityDegradeReason, ActivityTimeSource, ArtifactConfidence,
    DormantDiscoveryConfig, EnvContext, ProjectEcosystem, ProtectedBlacklist,
    SHARED_HARDLINK_WARNING,
};

const MS_PER_HOUR: i64 = 3_600_000;
const MS_PER_DAY: i64 = 86_400_000;
const NOW_MS: i64 = 1_760_000_000_000; // Fixed deterministic epoch ms.
const MIB: u64 = 1024 * 1024;

#[inline]
fn days_ago(days: i64) -> i64 {
    NOW_MS - days * MS_PER_DAY
}

fn test_blacklist() -> ProtectedBlacklist {
    let mut env = EnvContext::new();
    env.set("SYSTEMDRIVE", "C:");
    env.set("SYSTEMROOT", r"C:\Windows");
    env.set("WINDIR", r"C:\Windows");
    env.set("PROGRAMFILES", r"C:\Program Files");
    env.set("PROGRAMFILES(X86)", r"C:\Program Files (x86)");
    env.set("PROGRAMDATA", r"C:\ProgramData");
    env.set("USERPROFILE", r"C:\Users\Alice");
    env.set("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local");
    env.set("APPDATA", r"C:\Users\Alice\AppData\Roaming");
    env.set("ONEDRIVE", r"C:\Users\Alice\OneDrive");
    ProtectedBlacklist::from_env(&env)
}

fn default_config() -> DormantDiscoveryConfig {
    DormantDiscoveryConfig {
        min_dormant_days: 30,
        min_bytes: 0,
        ecosystems: None,
        include_unknown_activity: true,
        usn_coverage_insufficient: false,
        now_unix_ms: Some(NOW_MS),
    }
}

/// Minimal `BinaryTreeV1` builder allowing full control over `TreeNode` fields (`frn`, `scan_mode`,
/// `walk_errors`, `hard_link_count`, `is_hardlink_duplicate`, `reparse_tag`, `is_cloud_placeholder`)
/// strictly in memory without touching disk.
struct WireTreeBuilder {
    volume: String,
    scan_mode: ScanMode,
    nodes: Vec<TreeNode>,
    walk_errors: u64,
    next_frn: u64,
}

impl WireTreeBuilder {
    fn new(volume: &str) -> Self {
        Self::with_mode(volume, ScanMode::MftRaw)
    }

    fn with_mode(volume: &str, scan_mode: ScanMode) -> Self {
        let root = TreeNode {
            parent: None,
            first_child: None,
            next_sibling: None,
            frn: if scan_mode == ScanMode::MftRaw {
                Some(5)
            } else {
                None
            },
            name: volume.to_string(),
            is_dir: true,
            is_meta: false,
            is_reparse_point: false,
            reparse_tag: None,
            is_cloud_placeholder: false,
            is_compressed_or_sparse: false,
            is_hardlink_duplicate: false,
            hard_link_count: 1,
            file_attributes: FILE_ATTR_DIRECTORY,
            modified_time_ms: days_ago(365),
            own_allocated_bytes: 0,
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            dir_count: 0,
        };
        Self {
            volume: volume.to_string(),
            scan_mode,
            nodes: vec![root],
            walk_errors: 0,
            next_frn: 100,
        }
    }

    fn set_walk_errors(&mut self, count: u64) {
        self.walk_errors = count;
    }

    fn push_node(&mut self, parent: NodeId, mut node: TreeNode) -> NodeId {
        let id = NodeId(self.nodes.len() as u32);
        node.parent = Some(parent);
        self.nodes.push(node);

        let parent_ref = &mut self.nodes[parent.index()];
        if let Some(mut cur) = parent_ref.first_child {
            while let Some(next) = self.nodes[cur.index()].next_sibling {
                cur = next;
            }
            self.nodes[cur.index()].next_sibling = Some(id);
        } else {
            parent_ref.first_child = Some(id);
        }
        id
    }

    fn alloc_frn(&mut self) -> u64 {
        let frn = self.next_frn;
        self.next_frn += 1;
        frn
    }

    fn add_dir(&mut self, parent: NodeId, name: &str, mtime_ms: i64) -> NodeId {
        let frn = if self.scan_mode == ScanMode::MftRaw {
            Some(self.alloc_frn())
        } else {
            None
        };
        self.push_node(
            parent,
            TreeNode {
                parent: Some(parent),
                first_child: None,
                next_sibling: None,
                frn,
                name: name.to_string(),
                is_dir: true,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: FILE_ATTR_DIRECTORY,
                modified_time_ms: mtime_ms,
                own_allocated_bytes: 0,
                allocated_bytes: 0,
                logical_bytes: 0,
                file_count: 0,
                dir_count: 0,
            },
        )
    }

    fn add_file(&mut self, parent: NodeId, name: &str, bytes: u64, mtime_ms: i64) -> NodeId {
        let frn = Some(self.alloc_frn());
        self.push_node(
            parent,
            TreeNode {
                parent: Some(parent),
                first_child: None,
                next_sibling: None,
                frn,
                name: name.to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: 0x20,
                modified_time_ms: mtime_ms,
                own_allocated_bytes: bytes,
                allocated_bytes: bytes,
                logical_bytes: bytes,
                file_count: 1,
                dir_count: 0,
            },
        )
    }

    fn node_mut(&mut self, id: NodeId) -> &mut TreeNode {
        &mut self.nodes[id.index()]
    }

    fn build(mut self) -> DirectoryTree {
        // Recompute subtree aggregates bottom-up.
        let n = self.nodes.len();
        for node in &mut self.nodes {
            if node.is_dir || node.is_hardlink_duplicate {
                node.own_allocated_bytes = 0;
                node.allocated_bytes = 0;
                node.logical_bytes = 0;
                node.file_count = 0;
                node.dir_count = 0;
            } else if node.is_cloud_placeholder {
                node.own_allocated_bytes = 0;
                node.allocated_bytes = 0;
                node.file_count = 1;
                node.dir_count = 0;
            } else {
                node.allocated_bytes = node.own_allocated_bytes;
                node.file_count = 1;
                node.dir_count = 0;
            }
        }
        for i in (1..n).rev() {
            let (parent, alloc, logical, files, dirs, is_dir) = {
                let node = &self.nodes[i];
                (
                    node.parent.unwrap(),
                    node.allocated_bytes,
                    node.logical_bytes,
                    node.file_count,
                    node.dir_count,
                    node.is_dir,
                )
            };
            let p = &mut self.nodes[parent.index()];
            p.allocated_bytes += alloc;
            p.logical_bytes += logical;
            p.file_count += files;
            p.dir_count += dirs + u64::from(is_dir);
        }

        let mut stats = TreeStats {
            file_allocated: self.nodes[0].allocated_bytes,
            total_logical_bytes: self.nodes[0].logical_bytes,
            total_files: self.nodes[0].file_count,
            total_dirs: self.nodes[0].dir_count,
            total_nodes: self.nodes.len() as u64,
            walk_errors: self.walk_errors,
            ..TreeStats::default()
        };
        for node in &self.nodes {
            if !node.is_dir && node.is_meta {
                stats.meta_file_bytes += node.own_allocated_bytes;
            }
            if node.is_hardlink_duplicate {
                stats.hardlink_duplicate_entries += 1;
            }
            if !node.is_dir && node.is_cloud_placeholder {
                stats.cloud_placeholder_files += 1;
                stats.cloud_placeholder_logical_bytes += node.logical_bytes;
            }
            if node.is_reparse_point {
                stats.reparse_point_nodes += 1;
            }
        }

        let mut out = Vec::new();
        out.extend_from_slice(&BINARY_TREE_V1_MAGIC);
        out.extend_from_slice(&BINARY_TREE_V1_VERSION.to_le_bytes());
        out.push(match self.scan_mode {
            ScanMode::MftRaw => 0,
            ScanMode::WalkFallback => 1,
        });
        out.push(0);
        let vol_bytes = self.volume.as_bytes();
        out.extend_from_slice(&(vol_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(vol_bytes);

        for val in [
            stats.file_allocated,
            stats.total_logical_bytes,
            stats.meta_file_bytes,
            stats.total_files,
            stats.total_dirs,
            stats.total_nodes,
            stats.hardlink_duplicate_entries,
            stats.hardlink_deduped_bytes,
            stats.cloud_placeholder_files,
            stats.cloud_placeholder_logical_bytes,
            stats.reparse_point_nodes,
            stats.skipped_reparse_dirs,
            stats.orphan_nodes,
            stats.cycles_broken,
            stats.walk_errors,
        ] {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&(self.nodes.len() as u32).to_le_bytes());

        for node in &self.nodes {
            out.extend_from_slice(&node.parent.map_or(u32::MAX, |id| id.0).to_le_bytes());
            out.extend_from_slice(&node.first_child.map_or(u32::MAX, |id| id.0).to_le_bytes());
            out.extend_from_slice(&node.next_sibling.map_or(u32::MAX, |id| id.0).to_le_bytes());
            match node.frn {
                Some(frn) => {
                    out.push(1);
                    out.extend_from_slice(&frn.to_le_bytes());
                }
                None => {
                    out.push(0);
                    out.extend_from_slice(&0u64.to_le_bytes());
                }
            }
            let mut flags = 0u8;
            if node.is_dir {
                flags |= 1 << 0;
            }
            if node.is_meta {
                flags |= 1 << 1;
            }
            if node.is_reparse_point {
                flags |= 1 << 2;
            }
            if node.is_cloud_placeholder {
                flags |= 1 << 3;
            }
            if node.is_compressed_or_sparse {
                flags |= 1 << 4;
            }
            if node.is_hardlink_duplicate {
                flags |= 1 << 5;
            }
            out.push(flags);
            match node.reparse_tag {
                Some(tag) => {
                    out.push(1);
                    out.extend_from_slice(&tag.to_le_bytes());
                }
                None => {
                    out.push(0);
                    out.extend_from_slice(&0u32.to_le_bytes());
                }
            }
            out.extend_from_slice(&node.hard_link_count.to_le_bytes());
            out.extend_from_slice(&node.file_attributes.to_le_bytes());
            out.extend_from_slice(&node.modified_time_ms.to_le_bytes());
            out.extend_from_slice(&node.own_allocated_bytes.to_le_bytes());
            out.extend_from_slice(&node.allocated_bytes.to_le_bytes());
            out.extend_from_slice(&node.logical_bytes.to_le_bytes());
            out.extend_from_slice(&node.file_count.to_le_bytes());
            out.extend_from_slice(&node.dir_count.to_le_bytes());
            let name_bytes = node.name.as_bytes();
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(name_bytes);
        }

        decode_tree_binary(&out).expect("decode synthetic BinaryTreeV1")
    }
}

#[test]
fn recognizes_all_five_ecosystems_and_rejects_false_positives() {
    let mut b = WireTreeBuilder::new("Z:");
    let work = b.add_dir(NodeId::ROOT, "work", days_ago(100));
    let old = days_ago(60);

    // 1. Cargo (valid - uppercase Windows case + release marker)
    let rust_ok = b.add_dir(work, "rust-ok", old);
    b.add_file(rust_ok, "CARGO.TOML", 1024, old);
    let rust_target = b.add_dir(rust_ok, "TARGET", old);
    let rust_rel = b.add_dir(rust_target, "release", old);
    b.add_file(rust_rel, "app.exe", 50 * MIB, old);

    // 1b. Cargo (valid - .rustc_info.json marker)
    let rust_info = b.add_dir(work, "rust-info", old);
    b.add_file(rust_info, "Cargo.toml", 512, old);
    let t2 = b.add_dir(rust_info, "target", old);
    b.add_file(t2, ".rustc_info.json", 12 * MIB, old);

    // 1c. Cargo (valid - CACHEDIR.TAG marker)
    let rust_tag = b.add_dir(work, "rust-tag", old);
    b.add_file(rust_tag, "Cargo.toml", 512, old);
    let t3 = b.add_dir(rust_tag, "target", old);
    b.add_file(t3, "CACHEDIR.TAG", 11 * MIB, old);

    // 1d. Cargo (invalid - missing inner marker)
    let rust_bad = b.add_dir(work, "rust-bad", old);
    b.add_file(rust_bad, "Cargo.toml", 512, old);
    let tb = b.add_dir(rust_bad, "target", old);
    b.add_file(tb, "notes.txt", 20 * MIB, old);

    // 1e. Cargo (invalid - `debug` is a file, not a dir)
    let rust_bad_file = b.add_dir(work, "rust-bad-file", old);
    b.add_file(rust_bad_file, "Cargo.toml", 512, old);
    let tbf = b.add_dir(rust_bad_file, "target", old);
    b.add_file(tbf, "debug", 20 * MIB, old);

    // 2. Node with lockfile (pnpm-lock.yaml)
    let node_locked = b.add_dir(work, "node-locked", old);
    b.add_file(node_locked, "package.json", 512, old);
    b.add_file(node_locked, "pnpm-lock.yaml", 2048, old);
    let nm1 = b.add_dir(node_locked, "Node_Modules", old);
    b.add_file(nm1, "bundle.js", 40 * MIB, old);

    // 2b. Node without lockfile
    let node_unlocked = b.add_dir(work, "node-unlocked", old);
    b.add_file(node_unlocked, "package.json", 512, old);
    let nm2 = b.add_dir(node_unlocked, "node_modules", old);
    b.add_file(nm2, "bundle.js", 35 * MIB, old);

    // 2c. Node invalid (no package.json)
    let node_bad = b.add_dir(work, "node-bad", old);
    let nm_bad = b.add_dir(node_bad, "node_modules", old);
    b.add_file(nm_bad, "bundle.js", 35 * MIB, old);

    // 3. .NET with .csproj (both bin and obj)
    let dn_ok = b.add_dir(work, "dotnet-ok", old);
    b.add_file(dn_ok, "MyApp.csproj", 1024, old);
    let dn_bin = b.add_dir(dn_ok, "bin", old);
    b.add_file(dn_bin, "MyApp.dll", 30 * MIB, old);
    let dn_obj = b.add_dir(dn_ok, "obj", old);
    b.add_file(dn_obj, "MyApp.pdb", 25 * MIB, old);

    // 3b. .NET invalid (.sln alone must NOT match)
    let dn_sln = b.add_dir(work, "dotnet-sln-only", old);
    b.add_file(dn_sln, "Suite.sln", 1024, old);
    let dn_sln_bin = b.add_dir(dn_sln, "bin", old);
    b.add_file(dn_sln_bin, "tool.exe", 80 * MIB, old);

    // 3c. .NET invalid (empty stem `.csproj`)
    let dn_empty_stem = b.add_dir(work, "dotnet-empty-stem", old);
    b.add_file(dn_empty_stem, ".csproj", 128, old);
    let dn_es_bin = b.add_dir(dn_empty_stem, "bin", old);
    b.add_file(dn_es_bin, "x.dll", 20 * MIB, old);

    // 3d. .NET invalid (`.csproj` is a directory)
    let dn_dir_proj = b.add_dir(work, "dotnet-dir-proj", old);
    b.add_dir(dn_dir_proj, "Fake.csproj", old);
    let dn_dp_obj = b.add_dir(dn_dir_proj, "obj", old);
    b.add_file(dn_dp_obj, "x.pdb", 20 * MIB, old);

    // 4. Gradle valid (build.gradle.kts + intermediates subdir)
    let gr_ok = b.add_dir(work, "gradle-ok", old);
    b.add_file(gr_ok, "build.gradle.kts", 1024, old);
    let gr_build = b.add_dir(gr_ok, "build", old);
    let gr_inter = b.add_dir(gr_build, "intermediates", old);
    b.add_file(gr_inter, "out.dex", 22 * MIB, old);

    // 4b. Gradle invalid (no standard output subdir)
    let gr_bad = b.add_dir(work, "gradle-bad", old);
    b.add_file(gr_bad, "build.gradle", 1024, old);
    let gr_bad_build = b.add_dir(gr_bad, "build", old);
    let custom = b.add_dir(gr_bad_build, "release-assets", old);
    b.add_file(custom, "banner.png", 20 * MIB, old);

    // 4c. Gradle invalid (`classes` is a file, not a dir)
    let gr_bad_file = b.add_dir(work, "gradle-bad-file", old);
    b.add_file(gr_bad_file, "build.gradle", 1024, old);
    let gr_bf_build = b.add_dir(gr_bad_file, "build", old);
    b.add_file(gr_bf_build, "classes", 20 * MIB, old);

    // 5. Python valid (.venv + pyvenv.cfg + pyproject.toml)
    let py_ok = b.add_dir(work, "py-ok", old);
    b.add_file(py_ok, "pyproject.toml", 512, old);
    let py_venv = b.add_dir(py_ok, ".venv", old);
    b.add_file(py_venv, "pyvenv.cfg", 128, old);
    b.add_file(py_venv, "site.whl", 18 * MIB, old);

    // 5b. Python valid (venv + pyvenv.cfg + requirements.txt)
    let py_ok2 = b.add_dir(work, "py-ok2", old);
    b.add_file(py_ok2, "requirements.txt", 256, old);
    let py_venv2 = b.add_dir(py_ok2, "venv", old);
    b.add_file(py_venv2, "pyvenv.cfg", 128, old);
    b.add_file(py_venv2, "pkg.bin", 16 * MIB, old);

    // 5c. Python invalid (missing pyvenv.cfg)
    let py_no_cfg = b.add_dir(work, "py-no-cfg", old);
    b.add_file(py_no_cfg, "pyproject.toml", 256, old);
    let py_nc_v = b.add_dir(py_no_cfg, ".venv", old);
    b.add_file(py_nc_v, "pkg.bin", 20 * MIB, old);

    // 5d. Python invalid (missing manifest)
    let py_no_mf = b.add_dir(work, "py-no-mf", old);
    let py_nm_v = b.add_dir(py_no_mf, ".venv", old);
    b.add_file(py_nm_v, "pyvenv.cfg", 128, old);
    b.add_file(py_nm_v, "pkg.bin", 20 * MIB, old);

    let tree = b.build();
    let report = discover_dormant_artifacts(&tree, &test_blacklist(), &default_config());

    assert_eq!(report.artifacts.len(), 10);
    let find = |suffix: &str| {
        report
            .artifacts
            .iter()
            .find(|a| a.artifact_path.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing artifact ending with {suffix}"))
    };

    let c1 = find(r"rust-ok\TARGET");
    assert_eq!(c1.ecosystem, ProjectEcosystem::Cargo);
    assert_eq!(c1.detection_confidence, ArtifactConfidence::High);
    assert!(c1.default_selected);

    assert!(find(r"rust-info\target").default_selected);
    assert!(find(r"rust-tag\target").default_selected);

    let nl = find(r"node-locked\Node_Modules");
    assert_eq!(nl.ecosystem, ProjectEcosystem::Node);
    assert_eq!(nl.detection_confidence, ArtifactConfidence::High);
    assert_eq!(nl.evidence.has_lockfile, Some(true));
    assert!(nl.default_selected);

    let nu = find(r"node-unlocked\node_modules");
    assert_eq!(nu.ecosystem, ProjectEcosystem::Node);
    assert_eq!(nu.detection_confidence, ArtifactConfidence::Medium);
    assert_eq!(nu.evidence.has_lockfile, Some(false));
    assert!(!nu.default_selected);
    assert!(!nu.warnings.is_empty());

    let db = find(r"dotnet-ok\bin");
    let do_ = find(r"dotnet-ok\obj");
    assert_eq!(db.ecosystem, ProjectEcosystem::Dotnet);
    assert_eq!(do_.ecosystem, ProjectEcosystem::Dotnet);
    assert_eq!(db.project_root_id, do_.project_root_id);
    assert!(db.default_selected && do_.default_selected);

    let gr = find(r"gradle-ok\build");
    assert_eq!(gr.ecosystem, ProjectEcosystem::Gradle);
    assert_eq!(gr.detection_confidence, ArtifactConfidence::Medium);
    assert!(!gr.default_selected);

    let p1 = find(r"py-ok\.venv");
    let p2 = find(r"py-ok2\venv");
    assert_eq!(p1.ecosystem, ProjectEcosystem::Python);
    assert_eq!(p1.detection_confidence, ArtifactConfidence::Medium);
    assert!(!p1.default_selected);
    assert!(!p2.default_selected);

    // Ensure negative fixtures are absent.
    for forbidden in [
        "rust-bad",
        "rust-bad-file",
        "node-bad",
        "dotnet-sln-only",
        "dotnet-empty-stem",
        "dotnet-dir-proj",
        "gradle-bad",
        "gradle-bad-file",
        "py-no-cfg",
        "py-no-mf",
    ] {
        assert!(
            !report.artifacts.iter().any(|a| a.project_name == forbidden),
            "false positive matched: {forbidden}"
        );
    }
}

#[test]
fn separates_regular_file_mtime_from_directory_mtime_and_skips_git_objects() {
    let mut b = WireTreeBuilder::new("D:");
    let work = b.add_dir(NodeId::ROOT, "work", days_ago(200));

    // Case A: Directory mtime is 1 day ago, but regular files are 90 days ago -> dormant!
    let proj_a = b.add_dir(work, "fresh-dir-stale-files", days_ago(1));
    b.add_file(proj_a, "Cargo.toml", 512, days_ago(90));
    let src_a = b.add_dir(proj_a, "src", days_ago(1));
    b.add_file(src_a, "main.rs", 2048, days_ago(90));
    let tgt_a = b.add_dir(proj_a, "target", days_ago(1));
    let dbg_a = b.add_dir(tgt_a, "debug", days_ago(1));
    // Artifact file modified 1 day ago must NOT make project active.
    b.add_file(dbg_a, "app.exe", 10 * MIB, days_ago(1));

    // Case B: Directory mtime is 120 days ago, deep regular file is 2 days ago -> active (skipped)!
    let proj_b = b.add_dir(work, "stale-dir-fresh-file", days_ago(120));
    b.add_file(proj_b, "Cargo.toml", 512, days_ago(120));
    let src_b = b.add_dir(proj_b, "src", days_ago(120));
    b.add_file(src_b, "lib.rs", 1024, days_ago(2));
    let tgt_b = b.add_dir(proj_b, "target", days_ago(120));
    let dbg_b = b.add_dir(tgt_b, "debug", days_ago(120));
    b.add_file(dbg_b, "app.exe", 10 * MIB, days_ago(120));

    // Case C: `.git/objects` touched 1 day ago -> ignored, project stays dormant.
    let proj_c = b.add_dir(work, "git-objects-fresh", days_ago(60));
    b.add_file(proj_c, "Cargo.toml", 512, days_ago(60));
    let git_c = b.add_dir(proj_c, ".git", days_ago(60));
    let objs_c = b.add_dir(git_c, "objects", days_ago(1));
    b.add_file(objs_c, "pack-abc.pack", 1024, days_ago(1));
    let tgt_c = b.add_dir(proj_c, "target", days_ago(60));
    let dbg_c = b.add_dir(tgt_c, "debug", days_ago(60));
    b.add_file(dbg_c, "app.exe", 10 * MIB, days_ago(60));

    // Case D: `.git/index` touched 1 day ago -> active (skipped).
    let proj_d = b.add_dir(work, "git-index-fresh", days_ago(60));
    b.add_file(proj_d, "Cargo.toml", 512, days_ago(60));
    let git_d = b.add_dir(proj_d, ".git", days_ago(1));
    b.add_file(git_d, "index", 1024, days_ago(1));
    let tgt_d = b.add_dir(proj_d, "target", days_ago(60));
    let dbg_d = b.add_dir(tgt_d, "debug", days_ago(60));
    b.add_file(dbg_d, "app.exe", 10 * MIB, days_ago(60));

    let tree = b.build();
    let report = discover_dormant_artifacts(&tree, &test_blacklist(), &default_config());

    assert_eq!(report.skipped_active_count, 2);
    assert_eq!(report.artifacts.len(), 2);

    let a = report
        .artifacts
        .iter()
        .find(|x| x.project_name == "fresh-dir-stale-files")
        .unwrap();
    assert_eq!(a.activity.time_source, ActivityTimeSource::RegularFiles);
    assert_eq!(a.activity.days_since_activity, Some(90));
    assert_eq!(a.activity.latest_file_mtime_ms, Some(days_ago(90)));
    assert_eq!(a.activity.latest_dir_mtime_ms, Some(days_ago(1)));
    assert_eq!(a.activity.confidence, ArtifactConfidence::High);
    assert!(a.default_selected);

    let c = report
        .artifacts
        .iter()
        .find(|x| x.project_name == "git-objects-fresh")
        .unwrap();
    assert_eq!(c.activity.days_since_activity, Some(60));
    assert!(c.default_selected);
}

#[test]
fn degrades_confidence_and_unchecks_on_missing_mtime_identity_future_walk_errors_and_usn() {
    let old = days_ago(60);

    // 1. Missing regular file mtime (partial `0`).
    let mut b = WireTreeBuilder::new("D:");
    let p = b.add_dir(NodeId::ROOT, "partial-zero-mtime", old);
    b.add_file(p, "Cargo.toml", 512, old);
    b.add_file(p, "unknown.rs", 512, 0);
    let t = b.add_dir(p, "target", old);
    let d = b.add_dir(t, "debug", old);
    b.add_file(d, "a.exe", 5 * MIB, old);
    let r = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(r.artifacts[0].activity.confidence, ArtifactConfidence::Low);
    assert!(!r.artifacts[0].default_selected);
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::MissingFileMtime));

    // 2. All regular file mtimes are 0 -> directory fallback only.
    let mut b = WireTreeBuilder::new("D:");
    let p = b.add_dir(NodeId::ROOT, "dir-fallback-only", old);
    b.add_file(p, "Cargo.toml", 512, 0);
    let t = b.add_dir(p, "target", old);
    let d = b.add_dir(t, "debug", old);
    b.add_file(d, "a.exe", 5 * MIB, old);
    let r = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(
        r.artifacts[0].activity.time_source,
        ActivityTimeSource::DirectoryFallback
    );
    assert_eq!(r.artifacts[0].activity.confidence, ArtifactConfidence::Low);
    assert!(!r.artifacts[0].default_selected);
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::DirectoryTimeFallbackOnly));

    // 3. All files and dirs have mtime 0 -> Unavailable; filtered when include_unknown_activity=false.
    let mut b = WireTreeBuilder::new("D:");
    let p = b.add_dir(NodeId::ROOT, "all-zero", 0);
    b.add_file(p, "Cargo.toml", 512, 0);
    let t = b.add_dir(p, "target", 0);
    let d = b.add_dir(t, "debug", 0);
    b.add_file(d, "a.exe", 5 * MIB, 0);
    let tree = b.build();
    let r = discover_dormant_artifacts(&tree, &test_blacklist(), &default_config());
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(
        r.artifacts[0].activity.time_source,
        ActivityTimeSource::Unavailable
    );
    assert!(!r.artifacts[0].default_selected);
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::UnavailableActivityTime));

    let mut cfg_strict = default_config();
    cfg_strict.include_unknown_activity = false;
    let r_strict = discover_dormant_artifacts(&tree, &test_blacklist(), &cfg_strict);
    assert!(r_strict.artifacts.is_empty());
    assert_eq!(r_strict.skipped_unknown_activity_count, 1);

    // 4. WalkFallback: directory `frn: None` is normal when file `frn: Some(...)` -> NO degrade!
    let mut b = WireTreeBuilder::with_mode("D:", ScanMode::WalkFallback);
    let p = b.add_dir(NodeId::ROOT, "walk-ok", old);
    b.add_file(p, "Cargo.toml", 512, old);
    let t = b.add_dir(p, "target", old);
    let d = b.add_dir(t, "debug", old);
    b.add_file(d, "a.exe", 5 * MIB, old);
    // Cloud placeholder file with `frn: None` also must not degrade.
    let cloud_f = b.add_file(p, "cloud.txt", 100, old);
    b.node_mut(cloud_f).frn = None;
    b.node_mut(cloud_f).is_cloud_placeholder = true;
    let r = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(r.artifacts[0].activity.confidence, ArtifactConfidence::High);
    assert!(r.artifacts[0].default_selected);

    // 5. Missing regular file identity inside artifact root (`walker.rs:325-335`).
    let mut b = WireTreeBuilder::with_mode("D:", ScanMode::WalkFallback);
    let p = b.add_dir(NodeId::ROOT, "missing-id", old);
    b.add_file(p, "Cargo.toml", 512, old);
    let t = b.add_dir(p, "target", old);
    let d = b.add_dir(t, "debug", old);
    let f = b.add_file(d, "a.exe", 5 * MIB, old);
    b.node_mut(f).frn = None;
    let r = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(r.artifacts[0].activity.confidence, ArtifactConfidence::Low);
    assert!(!r.artifacts[0].default_selected);
    assert_eq!(r.artifacts[0].hardlinks.missing_identity_file_count, 1);
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::MissingFileIdentity));

    // 6. Future timestamp anomaly (> now + 1 day) degrades; +12h does not degrade.
    let mut b = WireTreeBuilder::new("D:");
    let p = b.add_dir(NodeId::ROOT, "future-skew", old);
    b.add_file(p, "Cargo.toml", 512, old);
    b.add_file(p, "future.rs", 512, NOW_MS + 2 * MS_PER_DAY);
    let t = b.add_dir(p, "target", old);
    let d = b.add_dir(t, "debug", old);
    b.add_file(d, "a.exe", 5 * MIB, old);
    let r = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(r.artifacts[0].activity.confidence, ArtifactConfidence::Low);
    assert!(!r.artifacts[0].default_selected);
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::FutureTimestampAnomaly));

    let mut b_ok = WireTreeBuilder::new("D:");
    let p_ok = b_ok.add_dir(NodeId::ROOT, "mild-skew", old);
    b_ok.add_file(p_ok, "Cargo.toml", 512, NOW_MS + 12 * MS_PER_HOUR);
    let t_ok = b_ok.add_dir(p_ok, "target", old);
    let d_ok = b_ok.add_dir(t_ok, "debug", old);
    b_ok.add_file(d_ok, "a.exe", 5 * MIB, old);
    let mut cfg0 = default_config();
    cfg0.min_dormant_days = 0;
    let r_ok = discover_dormant_artifacts(&b_ok.build(), &test_blacklist(), &cfg0);
    assert_eq!(r_ok.artifacts.len(), 1);
    assert_eq!(
        r_ok.artifacts[0].activity.confidence,
        ArtifactConfidence::High
    );
    assert!(r_ok.artifacts[0].default_selected);

    // 7. walk_errors > 0 and usn_coverage_insufficient both degrade.
    let mut b = WireTreeBuilder::with_mode("D:", ScanMode::WalkFallback);
    b.set_walk_errors(3);
    let p = b.add_dir(NodeId::ROOT, "walk-err", old);
    b.add_file(p, "Cargo.toml", 512, old);
    let t = b.add_dir(p, "target", old);
    let d = b.add_dir(t, "debug", old);
    b.add_file(d, "a.exe", 5 * MIB, old);
    let mut cfg_usn = default_config();
    cfg_usn.usn_coverage_insufficient = true;
    let r = discover_dormant_artifacts(&b.build(), &test_blacklist(), &cfg_usn);
    assert_eq!(r.artifacts.len(), 1);
    assert_eq!(r.artifacts[0].activity.confidence, ArtifactConfidence::Low);
    assert!(!r.artifacts[0].default_selected);
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::PartialScanInaccessible));
    assert!(r.artifacts[0]
        .activity
        .degrade_reasons
        .contains(&ActivityDegradeReason::UsnCoverageInsufficient));
}

#[test]
fn folds_same_and_cross_ecosystem_nested_artifacts_without_double_counting() {
    let old = days_ago(90);
    let mut b = WireTreeBuilder::new("D:");
    let work = b.add_dir(NodeId::ROOT, "work", old);

    // Outer Cargo `target` containing nested Gradle `build` and nested Node `node_modules`
    // (which itself contains a second nested `node_modules`).
    let proj = b.add_dir(work, "mega", old);
    b.add_file(proj, "Cargo.toml", 512, old);
    let target = b.add_dir(proj, "target", old);
    let debug = b.add_dir(target, "debug", old);
    b.add_file(debug, "app.exe", 10 * MIB, old);

    let sub_gradle = b.add_dir(debug, "sub-gradle", old);
    b.add_file(sub_gradle, "build.gradle", 256, old);
    let g_build = b.add_dir(sub_gradle, "build", old);
    let g_cls = b.add_dir(g_build, "classes", old);
    b.add_file(g_cls, "A.class", 4 * MIB, old);

    let sub_node = b.add_dir(debug, "sub-node", old);
    b.add_file(sub_node, "package.json", 256, old);
    let nm_outer = b.add_dir(sub_node, "node_modules", old);
    b.add_file(nm_outer, "a.js", 3 * MIB, old);
    let pkg_a = b.add_dir(nm_outer, "pkg-a", old);
    b.add_file(pkg_a, "package.json", 128, old);
    let nm_inner = b.add_dir(pkg_a, "node_modules", old);
    b.add_file(nm_inner, "b.js", 2 * MIB, old);

    let tree = b.build();
    let report = discover_dormant_artifacts(&tree, &test_blacklist(), &default_config());
    assert_eq!(report.artifacts.len(), 1);
    let root = &report.artifacts[0];
    assert_eq!(root.ecosystem, ProjectEcosystem::Cargo);
    assert_eq!(root.evidence.folded_nested_count, 3);
    assert_eq!(
        root.evidence.folded_nested_ecosystems,
        vec![ProjectEcosystem::Node, ProjectEcosystem::Gradle]
    );
    assert_eq!(report.folded_nested_total, 3);
    assert_eq!(report.total_allocated_bytes, root.allocated_bytes);
    // Exact subtree total: 10 + 4 + 3 + 2 MiB + tiny manifests (no double count).
    assert_eq!(root.allocated_bytes, 19 * MIB + 256 + 256 + 128);

    // Filtering to Gradle must NOT expose the nested `build` inside `target`!
    let mut cfg_gradle = default_config();
    cfg_gradle.ecosystems = Some(vec![ProjectEcosystem::Gradle]);
    let report_gradle = discover_dormant_artifacts(&tree, &test_blacklist(), &cfg_gradle);
    assert!(report_gradle.artifacts.is_empty());
    assert_eq!(report_gradle.skipped_ecosystem_count, 1);
}

#[test]
fn flags_shared_hardlinks_honestly_and_keeps_hybrid_project_artifacts_separate() {
    let old = days_ago(50);
    let mut b = WireTreeBuilder::new("D:");
    let proj = b.add_dir(NodeId::ROOT, "hybrid", old);
    b.add_file(proj, "Cargo.toml", 512, old);
    b.add_file(proj, "package.json", 512, old);
    b.add_file(proj, "pnpm-lock.yaml", 512, old);

    let tgt = b.add_dir(proj, "target", old);
    let dbg = b.add_dir(tgt, "debug", old);
    b.add_file(dbg, "bin.exe", 20 * MIB, days_ago(1));

    let nm = b.add_dir(proj, "node_modules", old);
    let primary = b.add_file(nm, "shared-a.js", 5 * MIB, days_ago(1));
    b.node_mut(primary).hard_link_count = 3;
    let dup = b.add_file(nm, "shared-b.js", 5 * MIB, days_ago(1));
    b.node_mut(dup).hard_link_count = 3;
    b.node_mut(dup).is_hardlink_duplicate = true;
    // WOF-compressed regular file is NOT a name surrogate and should be processed normally.
    let wof = b.add_file(nm, "unique.js", 2 * MIB, old);
    b.node_mut(wof).is_reparse_point = true;
    b.node_mut(wof).reparse_tag = Some(IO_REPARSE_TAG_WOF);
    b.node_mut(wof).file_attributes |= FILE_ATTR_REPARSE_POINT;

    let report = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(report.artifacts.len(), 2);

    let cargo = report
        .artifacts
        .iter()
        .find(|a| a.ecosystem == ProjectEcosystem::Cargo)
        .unwrap();
    assert!(!cargo.hardlinks.has_shared_hardlinks);
    assert!(!cargo.warnings.iter().any(|w| w == SHARED_HARDLINK_WARNING));
    assert_eq!(cargo.activity.days_since_activity, Some(50));

    let node = report
        .artifacts
        .iter()
        .find(|a| a.ecosystem == ProjectEcosystem::Node)
        .unwrap();
    assert!(node.hardlinks.has_shared_hardlinks);
    assert_eq!(node.hardlinks.shared_hardlink_file_count, 2);
    assert_eq!(node.hardlinks.deduped_duplicate_count, 1);
    assert_eq!(node.hardlinks.primary_shared_allocated_bytes, 5 * MIB);
    assert!(node.warnings.iter().any(|w| w == SHARED_HARDLINK_WARNING));
    assert_eq!(node.activity.days_since_activity, Some(50));
    assert!(node.default_selected);
}

#[test]
fn skips_protected_paths_meta_cloud_and_reparse_directories() {
    let old = days_ago(80);
    let mut b = WireTreeBuilder::new("C:");

    let add_cargo_proj = |b: &mut WireTreeBuilder, parent: NodeId, name: &str| -> NodeId {
        let p = b.add_dir(parent, name, old);
        b.add_file(p, "Cargo.toml", 512, old);
        let t = b.add_dir(p, "target", old);
        let d = b.add_dir(t, "debug", old);
        b.add_file(d, "a.exe", 10 * MIB, old);
        t
    };

    let win = b.add_dir(NodeId::ROOT, "Windows", old);
    let win_temp = b.add_dir(win, "Temp", old);
    add_cargo_proj(&mut b, win_temp, "in-win-temp");

    let win_old = b.add_dir(NodeId::ROOT, "Windows.old", old);
    add_cargo_proj(&mut b, win_old, "in-win-old");

    let recycle = b.add_dir(NodeId::ROOT, "$Recycle.Bin", old);
    add_cargo_proj(&mut b, recycle, "in-recycle");

    let users = b.add_dir(NodeId::ROOT, "Users", old);
    let alice = b.add_dir(users, "Alice", old);

    let onedrive = b.add_dir(alice, "OneDrive", old);
    add_cargo_proj(&mut b, onedrive, "in-onedrive");

    let appdata = b.add_dir(alice, "AppData", old);
    let local = b.add_dir(appdata, "Local", old);
    let packages = b.add_dir(local, "Packages", old);
    add_cargo_proj(&mut b, packages, "in-packages");
    let wsl = b.add_dir(local, "wsl", old);
    add_cargo_proj(&mut b, wsl, "in-wsl");

    let projects = b.add_dir(alice, "Projects", old);
    // Allowed normal project
    add_cargo_proj(&mut b, projects, "allowed-app");
    // Meta artifact dir
    let t_meta = add_cargo_proj(&mut b, projects, "meta-app");
    b.node_mut(t_meta).is_meta = true;
    // Cloud placeholder artifact dir
    let t_cloud = add_cargo_proj(&mut b, projects, "cloud-app");
    b.node_mut(t_cloud).is_cloud_placeholder = true;
    // Junction artifact dir
    let t_junc = add_cargo_proj(&mut b, projects, "junc-app");
    b.node_mut(t_junc).is_reparse_point = true;
    b.node_mut(t_junc).reparse_tag = Some(IO_REPARSE_TAG_MOUNT_POINT);
    // Symlink artifact dir
    let t_sym = add_cargo_proj(&mut b, projects, "sym-app");
    b.node_mut(t_sym).is_reparse_point = true;
    b.node_mut(t_sym).reparse_tag = Some(IO_REPARSE_TAG_SYMLINK);
    // Unknown reparse tag dir (fail-closed)
    let t_unk = add_cargo_proj(&mut b, projects, "unk-reparse-app");
    b.node_mut(t_unk).is_reparse_point = true;
    b.node_mut(t_unk).reparse_tag = None;

    let report = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(report.artifacts.len(), 1);
    assert_eq!(report.artifacts[0].project_name, "allowed-app");
    assert_eq!(
        report.artifacts[0].artifact_path,
        r"C:\Users\Alice\Projects\allowed-app\target"
    );
}

#[test]
fn filters_by_min_bytes_and_sorts_deterministically() {
    let old = days_ago(45);
    let mut b = WireTreeBuilder::new("E:");
    let work = b.add_dir(NodeId::ROOT, "work", old);

    let add_cargo = |b: &mut WireTreeBuilder, name: &str, bytes: u64, mtime: i64| {
        let p = b.add_dir(work, name, mtime);
        b.add_file(p, "Cargo.toml", 512, mtime);
        let t = b.add_dir(p, "target", mtime);
        let d = b.add_dir(t, "debug", mtime);
        b.add_file(d, "a.exe", bytes, mtime);
    };

    add_cargo(&mut b, "small", 512 * 1024, old);
    add_cargo(&mut b, "big-newer", 20 * MIB, days_ago(40));
    add_cargo(&mut b, "big-older", 20 * MIB, days_ago(90));
    add_cargo(&mut b, "huge", 50 * MIB, days_ago(35));

    let mut cfg = default_config();
    cfg.min_bytes = 5 * MIB;
    let report = discover_dormant_artifacts(&b.build(), &test_blacklist(), &cfg);

    assert_eq!(report.skipped_below_min_bytes_count, 1);
    let names: Vec<&str> = report
        .artifacts
        .iter()
        .map(|a| a.project_name.as_str())
        .collect();
    assert_eq!(names, vec!["huge", "big-older", "big-newer"]);
    assert_eq!(report.total_allocated_bytes, 90 * MIB);
    assert_eq!(report.default_selected_allocated_bytes, 90 * MIB);
}

#[test]
fn excludes_installed_apps_electron_resources_runtimes_and_binaries() {
    let old = days_ago(90);
    let mut b = WireTreeBuilder::new("C:");

    let add_node_bundle = |b: &mut WireTreeBuilder, parent: NodeId| {
        b.add_file(parent, "package.json", 2048, old);
        b.add_file(parent, "package-lock.json", 4096, old);
        let nm = b.add_dir(parent, "node_modules", old);
        b.add_file(nm, "bundle.js", 50 * MIB, old);
    };

    // 1. Program Files installed app
    let pf = b.add_dir(NodeId::ROOT, "Program Files", old);
    let vendor_app = b.add_dir(pf, "SomeIDE", old);
    add_node_bundle(&mut b, vendor_app);

    // 2. AppData\Local\Programs\Antigravity IDE\_\resources\app\node_modules
    let users = b.add_dir(NodeId::ROOT, "Users", old);
    let alice = b.add_dir(users, "Alice", old);
    let appdata = b.add_dir(alice, "AppData", old);
    let local = b.add_dir(appdata, "Local", old);
    let programs = b.add_dir(local, "Programs", old);
    let agy = b.add_dir(programs, "Antigravity IDE", old);
    let res = b.add_dir(agy, "resources", old);
    let res_app = b.add_dir(res, "app", old);
    add_node_bundle(&mut b, res_app);

    // 3. .cache\codex-runtimes\v1\node_modules
    let dot_cache = b.add_dir(alice, ".cache", old);
    let codex_rt = b.add_dir(dot_cache, "codex-runtimes", old);
    let v1 = b.add_dir(codex_rt, "v1", old);
    add_node_bundle(&mut b, v1);

    // 4. .workbuddy-ai\binaries\server\node_modules
    let wb = b.add_dir(alice, ".workbuddy-ai", old);
    let bins = b.add_dir(wb, "binaries", old);
    let srv = b.add_dir(bins, "server", old);
    add_node_bundle(&mut b, srv);

    // 5. .vscode\extensions\foo-ext\node_modules
    let vscode = b.add_dir(alice, ".vscode", old);
    let exts = b.add_dir(vscode, "extensions", old);
    let ext_dir = b.add_dir(exts, "foo-ext", old);
    add_node_bundle(&mut b, ext_dir);

    // 6. Non-workspace app bundle under AppData\Roaming\MyTool (no .git)
    let roaming = b.add_dir(appdata, "Roaming", old);
    let my_tool = b.add_dir(roaming, "MyTool", old);
    add_node_bundle(&mut b, my_tool);

    // 7. Legitimate dormant developer workspace under C:\Users\Alice\Projects\real-web-app
    let projects = b.add_dir(alice, "Projects", old);
    let real_proj = b.add_dir(projects, "real-web-app", old);
    add_node_bundle(&mut b, real_proj);

    let report = discover_dormant_artifacts(&b.build(), &test_blacklist(), &default_config());
    assert_eq!(
        report.artifacts.len(),
        1,
        "only real developer project must remain; got: {:?}",
        report
            .artifacts
            .iter()
            .map(|a| a.artifact_path.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(report.artifacts[0].project_name, "real-web-app");
    assert_eq!(
        report.artifacts[0].artifact_path,
        r"C:\Users\Alice\Projects\real-web-app\node_modules"
    );
}
