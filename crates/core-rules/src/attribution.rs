use std::collections::{HashMap, HashSet};

use core_mft::{DirectoryTree, NodeId};
use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::blacklist::{is_exact_or_under, ProtectedBlacklist, ProtectedPathKind};
use crate::engine::TreeClassification;
use crate::env::EnvContext;
use crate::inventory::{
    compact_identifier, extract_dir_from_registry_value, extract_significant_tokens,
    is_generic_container_segment, is_guid_like, is_indirect_resource_string, is_stopword,
    is_too_broad_install_dir, is_version_or_arch_token, strip_parenthetical_and_version_noise,
    AppxPackageEntry, AppxSource, InstalledSoftwareInventory, UninstallEntry, UninstallSource,
};
use crate::orphan::is_system_appx_package_name;
use crate::schema::RuleCategory;

/// Installation origin of a discovered or attributed software entity (Spec 04 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareInstallKind {
    Win32,
    Appx,
    System,
    RuleOnly,
}

/// Confidence tier of positive installed-software attribution (Spec 04 §5.2).
///
/// Ordered strictly from weakest to strongest so `ExactPath > StrongName > PublisherContainer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionConfidence {
    /// Only matches a publisher-level container (e.g. `AppData\Local\JetBrains`).
    PublisherContainer,
    /// High-confidence folder name or `Vendor\App` match inside a standard app container.
    StrongName,
    /// Direct hit on Uninstall `InstallLocation`/`DisplayIcon`/`UninstallString` or Appx `PackageFamilyName`.
    ExactPath,
}

/// Deduplicated, normalized installed software entity built from [`InstalledSoftwareInventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSoftwareEntity {
    /// Deterministic stable ID: `win32:<key>` | `appx:<family_lower>`.
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub install_kind: SoftwareInstallKind,
    pub inferred_category: RuleCategory,
    /// Normalized lowercase deduplicated installation directories.
    pub install_dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    #[serde(default)]
    pub is_system_component: bool,
    /// Validated local `.exe`/`.ico`/`.dll` path parsed from `UninstallEntry.display_icon`
    /// (rejects UNC paths and indirect `@...` resources; Spec 06 §7.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_icon_path: Option<String>,
    /// Optional signed icon index / negative Win32 resource ID parsed from `DisplayIcon` (default `0`).
    #[serde(default)]
    pub display_icon_index: i32,
}

/// Positive software ownership metadata attached to an otherwise-unclassified directory node.
///
/// Hard safety invariant (Spec 04 §5.1):
/// Positive attribution provides ownership context ONLY. It must NEVER alter a node's `risk_state`
/// (which remains `Unknown` 🟣, or `Forbidden` 🔴 for protected Appx containers) and must NEVER
/// promote a node into 🟢 `Safe` batch cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAttribution {
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub source_kind: SoftwareInstallKind,
    pub confidence: AttributionConfidence,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttributionContainerClass {
    AppContainer,
    Documents,
    AppxPackages,
}

#[derive(Debug, Clone)]
struct ContainerSpec {
    norm_root: String,
    class: AttributionContainerClass,
}

/// Pre-indexed positive software attribution engine built from [`InstalledSoftwareInventory`].
#[derive(Debug, Clone, Default)]
pub struct SoftwareAttributionIndex {
    entities: Vec<InstalledSoftwareEntity>,
    entity_by_id: HashMap<String, usize>,
    /// Normalized lowercase `install_dir` -> entity indices.
    install_dir_index: HashMap<String, Vec<usize>>,
    /// All strict ancestor prefixes of every indexed `install_dir` (for fast tree pruning).
    install_dir_ancestors: HashSet<String>,
    /// Lowercase `PackageFamilyName` -> entity index.
    appx_family_index: HashMap<String, usize>,
    /// Strong app identifier (`compact_name`, version-stripped name, non-GUID key, install leaf) -> entity indices.
    strong_name_index: HashMap<String, Vec<usize>>,
    /// Documents-eligible app name keys (display name / version-stripped name / non-GUID key) -> entity indices.
    documents_app_name_index: HashMap<String, Vec<usize>>,
    /// Normalized publisher key -> entity indices.
    publisher_index: HashMap<String, Vec<usize>>,
    /// Per-entity vendor corroboration keys (normalized publisher keys, publisher tokens, and
    /// install_dir vendor parent segments) for depth-2 `Vendor\App` matching.
    entity_vendor_keys: Vec<HashSet<String>>,
    /// Canonical display name per normalized publisher key (when unique across installed entities).
    publisher_display_names: HashMap<String, String>,
    /// Normalized publisher keys that collided across multiple distinct publishers (ambiguous).
    ambiguous_publisher_keys: HashSet<String>,
}

impl SoftwareAttributionIndex {
    /// Builds a deduplicated, deterministic [`SoftwareAttributionIndex`] from `inventory`.
    pub fn build(inventory: &InstalledSoftwareInventory) -> Self {
        if inventory.is_empty() {
            return Self::default();
        }

        let mut entities = Vec::new();
        let mut entity_strong_keys: Vec<HashSet<String>> = Vec::new();
        let mut entity_doc_keys: Vec<HashSet<String>> = Vec::new();
        let mut entity_vendor_keys: Vec<HashSet<String>> = Vec::new();
        let mut used_ids: HashSet<String> = HashSet::new();

        // 1. Deduplicate and merge Win32 Uninstall entries.
        let merged_win32 = merge_win32_entries(&inventory.uninstall_entries);
        for rec in merged_win32 {
            let base_key = if !rec.primary_registry_key.is_empty()
                && !is_guid_like(&rec.primary_registry_key)
            {
                sanitize_software_id_key(&rec.primary_registry_key)
            } else if !rec.compact_display_name.is_empty() {
                rec.compact_display_name.clone()
            } else {
                sanitize_software_id_key(&rec.primary_registry_key)
            };
            if base_key.is_empty() {
                continue;
            }
            let software_id = allocate_unique_id(&format!("win32:{base_key}"), &mut used_ids);
            let install_kind = if rec.is_system_component
                && rec
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains("microsoft"))
            {
                SoftwareInstallKind::System
            } else {
                SoftwareInstallKind::Win32
            };
            let inferred_category = infer_software_category(
                &rec.display_name,
                rec.publisher.as_deref(),
                None,
                rec.is_system_component,
            );

            let mut strong_keys = HashSet::new();
            let mut doc_keys = HashSet::new();
            let mut vendor_keys = HashSet::new();

            for raw_name in &rec.all_display_names {
                insert_app_name_keys(raw_name, &mut strong_keys);
                insert_app_name_keys(raw_name, &mut doc_keys);
            }
            for raw_key in &rec.all_non_guid_keys {
                insert_app_name_keys(raw_key, &mut strong_keys);
                insert_app_name_keys(raw_key, &mut doc_keys);
            }
            for dir in &rec.install_dirs {
                if let Some((leaf, vendor_parent)) = extract_install_leaf_and_vendor(dir) {
                    insert_segment_strong_key(leaf, &mut strong_keys);
                    if let Some(vendor) = vendor_parent {
                        insert_vendor_keys(vendor, &mut vendor_keys);
                    }
                }
            }
            for pub_str in &rec.all_publishers {
                insert_vendor_keys(pub_str, &mut vendor_keys);
            }

            entities.push(InstalledSoftwareEntity {
                software_id,
                display_name: rec.display_name,
                publisher: rec.publisher,
                install_kind,
                inferred_category,
                install_dirs: rec.install_dirs,
                package_family_name: None,
                is_system_component: rec.is_system_component,
                display_icon_path: rec.display_icon_path,
                display_icon_index: rec.display_icon_index,
            });
            entity_strong_keys.push(strong_keys);
            entity_doc_keys.push(doc_keys);
            entity_vendor_keys.push(vendor_keys);
        }

        // 2. Deduplicate Appx / MSIX packages by PackageFamilyName.
        let dedup_appx = deduplicate_appx_entries(&inventory.appx_packages);
        for pkg in dedup_appx {
            let fam_lower = pkg.package_family_name.trim().to_ascii_lowercase();
            if fam_lower.is_empty() {
                continue;
            }
            let software_id = allocate_unique_id(&format!("appx:{fam_lower}"), &mut used_ids);
            let is_system_component = is_system_appx_package_name(&pkg.package_name)
                || pkg.source == AppxSource::InboxStore;
            let install_kind = if is_system_component {
                SoftwareInstallKind::System
            } else {
                SoftwareInstallKind::Appx
            };
            let display_name = pkg
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !is_indirect_resource_string(s))
                .map(str::to_string)
                .unwrap_or_else(|| pkg.package_name.clone());

            let mut install_dirs = Vec::new();
            if let Some(loc) = &pkg.install_location {
                if let Some(dir) = extract_attribution_install_dir(loc, false) {
                    install_dirs.push(dir);
                }
            }
            let inferred_category = infer_software_category(
                &display_name,
                None,
                Some(&pkg.package_name),
                is_system_component,
            );

            let mut strong_keys = HashSet::new();
            let mut doc_keys = HashSet::new();
            let vendor_keys = HashSet::new();
            if !is_system_component {
                insert_app_name_keys(&display_name, &mut strong_keys);
                insert_app_name_keys(&display_name, &mut doc_keys);
            }

            entities.push(InstalledSoftwareEntity {
                software_id,
                display_name,
                publisher: None,
                install_kind,
                inferred_category,
                install_dirs,
                package_family_name: Some(pkg.package_family_name),
                is_system_component,
                display_icon_path: None,
                display_icon_index: 0,
            });
            entity_strong_keys.push(strong_keys);
            entity_doc_keys.push(doc_keys);
            entity_vendor_keys.push(vendor_keys);
        }

        // 3. Build fast O(1) lookup indexes.
        let mut entity_by_id = HashMap::with_capacity(entities.len());
        let mut install_dir_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut install_dir_ancestors: HashSet<String> = HashSet::new();
        let mut appx_family_index: HashMap<String, usize> = HashMap::new();
        let mut strong_name_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut documents_app_name_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut publisher_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut publisher_display_names: HashMap<String, String> = HashMap::new();
        let mut publisher_norm_owners: HashMap<String, HashSet<String>> = HashMap::new();

        for (idx, entity) in entities.iter().enumerate() {
            entity_by_id.insert(entity.software_id.clone(), idx);

            for dir in &entity.install_dirs {
                push_unique(&mut install_dir_index, dir.clone(), idx);
                insert_strict_ancestors(dir, &mut install_dir_ancestors);
            }

            if let Some(fam) = &entity.package_family_name {
                appx_family_index.insert(fam.trim().to_ascii_lowercase(), idx);
            }

            for key in &entity_strong_keys[idx] {
                push_unique(&mut strong_name_index, key.clone(), idx);
            }
            for key in &entity_doc_keys[idx] {
                push_unique(&mut documents_app_name_index, key.clone(), idx);
            }

            if let Some(pub_raw) = &entity.publisher {
                let pub_trimmed = pub_raw.trim();
                let canonical_owner = normalize_publisher_core(pub_trimmed);
                if !canonical_owner.is_empty() && !is_excluded_publisher_key(&canonical_owner) {
                    let mut pub_keys = HashSet::new();
                    let exact_pub = compact_identifier(pub_trimmed);
                    if is_valid_strong_key(&exact_pub) && !is_excluded_publisher_key(&exact_pub) {
                        pub_keys.insert(exact_pub);
                    }
                    if is_valid_strong_key(&canonical_owner) {
                        pub_keys.insert(canonical_owner.clone());
                    }
                    for pk in pub_keys {
                        push_unique(&mut publisher_index, pk.clone(), idx);
                        publisher_norm_owners
                            .entry(pk.clone())
                            .or_default()
                            .insert(canonical_owner.clone());
                        publisher_display_names
                            .entry(pk)
                            .and_modify(|existing| {
                                if pub_trimmed.len() < existing.len() {
                                    *existing = pub_trimmed.to_string();
                                }
                            })
                            .or_insert_with(|| pub_trimmed.to_string());
                    }
                }
            }
        }

        let ambiguous_publisher_keys: HashSet<String> = publisher_norm_owners
            .into_iter()
            .filter_map(|(k, owners)| (owners.len() > 1).then_some(k))
            .collect();

        Self {
            entities,
            entity_by_id,
            install_dir_index,
            install_dir_ancestors,
            appx_family_index,
            strong_name_index,
            documents_app_name_index,
            publisher_index,
            entity_vendor_keys,
            publisher_display_names,
            ambiguous_publisher_keys,
        }
    }

    /// Returns `true` when zero installed entities were indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Returns all deduplicated installed software entities.
    #[inline]
    pub fn entities(&self) -> &[InstalledSoftwareEntity] {
        &self.entities
    }

    /// Looks up a normalized installed entity by its stable `software_id`.
    #[inline]
    pub fn get_entity(&self, software_id: &str) -> Option<&InstalledSoftwareEntity> {
        self.entity_by_id
            .get(software_id)
            .and_then(|&idx| self.entities.get(idx))
    }

    /// Attempts positive installed-software attribution for a single directory path against `env`.
    ///
    /// Evaluation order (Spec 04 §5.3):
    /// 1. Tier 1 (`ExactPath`): Appx `PackageFamilyName` under `%LOCALAPPDATA%\Packages`, or
    ///    exact/descendant hit on any entity's validated `install_dir`.
    /// 2. Tier 2 (`StrongName`): `Vendor\App` (depth 2) or single folder name (depth 1) under the
    ///    7 standard app containers, or single folder name under `Documents` (excluding generic dirs).
    /// 3. Tier 3 (`PublisherContainer`): depth-1 folder under the 7 standard app containers
    ///    (excluding `Documents`) matching a unique non-generic installed publisher.
    pub fn match_directory_path(
        &self,
        path: &str,
        env: &EnvContext,
    ) -> Option<SoftwareAttribution> {
        if self.entities.is_empty() {
            return None;
        }
        let norm = normalize_path_for_hash(path);
        if norm.is_empty() {
            return None;
        }
        let containers = resolve_attribution_containers(env);
        self.match_directory_norm(&norm, &containers)
    }

    fn match_directory_norm(
        &self,
        norm: &str,
        containers: &[ContainerSpec],
    ) -> Option<SoftwareAttribution> {
        let container_match = match_most_specific_container(norm, containers);

        // Tier 1a: `%LOCALAPPDATA%\Packages\<PackageFamilyName>` exact match.
        if let Some((AttributionContainerClass::AppxPackages, rel_segs)) = &container_match {
            if rel_segs.len() == 1 {
                if let Some(&idx) = self.appx_family_index.get(rel_segs[0]) {
                    let entity = &self.entities[idx];
                    return Some(SoftwareAttribution {
                        software_id: entity.software_id.clone(),
                        display_name: entity.display_name.clone(),
                        publisher: entity.publisher.clone(),
                        source_kind: entity.install_kind,
                        confidence: AttributionConfidence::ExactPath,
                        reason: format!(
                            "精确匹配本机已安装 Appx/MSIX 应用容器 '{}'（仍受 AppData\\Local\\Packages 护栏保护）",
                            entity
                                .package_family_name
                                .as_deref()
                                .unwrap_or(&entity.display_name)
                        ),
                    });
                }
            }
            // Never run Tier 2/3 heuristics inside `%LOCALAPPDATA%\Packages`.
            return None;
        }

        // Tier 1b: Exact or descendant match against validated Uninstall/Appx `install_dirs`.
        if let Some(attr) = self.match_exact_install_dir(norm) {
            return Some(attr);
        }

        let (container_class, rel_segs) = container_match?;

        // Tier 2: StrongName inside 7 standard app containers (depth 1–2) or Documents (depth 1).
        match container_class {
            AttributionContainerClass::AppContainer => {
                if rel_segs.len() == 2 {
                    if let Some(attr) = self.match_vendor_app_pair(rel_segs[0], rel_segs[1]) {
                        return Some(attr);
                    }
                    return None;
                }
                if rel_segs.len() == 1 {
                    if let Some(attr) = self.match_single_app_segment(rel_segs[0], false) {
                        return Some(attr);
                    }
                    // Tier 3: PublisherContainer (depth 1 under 7 app containers, never Documents).
                    return self.match_publisher_container(rel_segs[0]);
                }
            }
            AttributionContainerClass::Documents => {
                if rel_segs.len() == 1 {
                    return self.match_single_app_segment(rel_segs[0], true);
                }
            }
            AttributionContainerClass::AppxPackages => {}
        }

        None
    }

    fn match_exact_install_dir(&self, norm: &str) -> Option<SoftwareAttribution> {
        // Walk from longest prefix (exact match) up to shortest so longest prefix wins first.
        let mut cursor = norm;
        loop {
            if let Some(indices) = self.install_dir_index.get(cursor) {
                let prefix_len = cursor.len();
                let candidates: Vec<(usize, usize)> =
                    indices.iter().map(|&idx| (idx, prefix_len)).collect();
                if let Some(winner_idx) = self.resolve_unique_winner(&candidates) {
                    let entity = &self.entities[winner_idx];
                    let reason = if cursor == norm {
                        format!("直接命中已安装程序安装目录（{}）", entity.display_name)
                    } else {
                        format!("位于已安装程序 '{}' 的安装目录子树下", entity.display_name)
                    };
                    return Some(SoftwareAttribution {
                        software_id: entity.software_id.clone(),
                        display_name: entity.display_name.clone(),
                        publisher: entity.publisher.clone(),
                        source_kind: entity.install_kind,
                        confidence: AttributionConfidence::ExactPath,
                        reason,
                    });
                }
                // Strict tie at longest matching install_dir -> fail closed ("宁缺毋滥").
                return None;
            }
            let Some((parent, _)) = cursor.rsplit_once('\\') else {
                break;
            };
            if parent.len() <= 2 {
                break;
            }
            cursor = parent;
        }
        None
    }

    fn match_vendor_app_pair(
        &self,
        vendor_seg: &str,
        app_seg: &str,
    ) -> Option<SoftwareAttribution> {
        if is_generic_container_segment(vendor_seg) || is_generic_container_segment(app_seg) {
            return None;
        }
        let app_keys = extract_lookup_keys_for_segment(app_seg);
        if app_keys.is_empty() {
            return None;
        }
        let vendor_lookup = extract_vendor_lookup_keys(vendor_seg);
        if vendor_lookup.is_empty() {
            return None;
        }

        let mut candidates: Vec<(usize, usize)> = Vec::new();
        let mut seen = HashSet::new();
        for key in &app_keys {
            if let Some(indices) = self.strong_name_index.get(key) {
                for &idx in indices {
                    if !seen.insert(idx) {
                        continue;
                    }
                    let corroborates = vendor_lookup
                        .iter()
                        .any(|vk| self.entity_vendor_keys[idx].contains(vk));
                    if corroborates {
                        candidates.push((idx, vendor_seg.len() + 1 + app_seg.len()));
                    }
                }
            }
        }

        let winner_idx = self.resolve_unique_winner(&candidates)?;
        let entity = &self.entities[winner_idx];
        Some(SoftwareAttribution {
            software_id: entity.software_id.clone(),
            display_name: entity.display_name.clone(),
            publisher: entity.publisher.clone(),
            source_kind: entity.install_kind,
            confidence: AttributionConfidence::StrongName,
            reason: format!(
                "匹配已安装程序 '{}' 的发行商/应用双层目录（{}\\{}）",
                entity.display_name, vendor_seg, app_seg
            ),
        })
    }

    fn match_single_app_segment(
        &self,
        dir_seg: &str,
        is_documents: bool,
    ) -> Option<SoftwareAttribution> {
        if is_generic_container_segment(dir_seg) || is_broad_os_or_driver_dir(dir_seg) {
            return None;
        }
        if is_documents && is_generic_documents_folder(dir_seg) {
            return None;
        }
        let keys = extract_lookup_keys_for_segment(dir_seg);
        if keys.is_empty() {
            return None;
        }

        let index = if is_documents {
            &self.documents_app_name_index
        } else {
            &self.strong_name_index
        };

        let mut candidates: Vec<(usize, usize)> = Vec::new();
        let mut seen = HashSet::new();
        for key in &keys {
            if let Some(indices) = index.get(key) {
                for &idx in indices {
                    if seen.insert(idx) {
                        candidates.push((idx, key.len()));
                    }
                }
            }
        }

        let winner_idx = self.resolve_unique_winner(&candidates)?;
        let entity = &self.entities[winner_idx];
        let location = if is_documents {
            "Documents 目录"
        } else {
            "标准应用容器"
        };
        Some(SoftwareAttribution {
            software_id: entity.software_id.clone(),
            display_name: entity.display_name.clone(),
            publisher: entity.publisher.clone(),
            source_kind: entity.install_kind,
            confidence: AttributionConfidence::StrongName,
            reason: format!(
                "在{}精确匹配已安装程序 '{}'（目录名：{}）",
                location, entity.display_name, dir_seg
            ),
        })
    }

    fn match_publisher_container(&self, dir_seg: &str) -> Option<SoftwareAttribution> {
        if is_generic_container_segment(dir_seg) || is_broad_os_or_driver_dir(dir_seg) {
            return None;
        }
        let key = compact_identifier(dir_seg);
        if !is_valid_strong_key(&key)
            || is_excluded_publisher_key(&key)
            || self.ambiguous_publisher_keys.contains(&key)
        {
            return None;
        }
        let indices = self.publisher_index.get(&key)?;
        if indices.is_empty() {
            return None;
        }

        // Prefer non-system components when present under this publisher.
        let non_sys: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| !self.entities[i].is_system_component)
            .collect();
        let pool = if !non_sys.is_empty() {
            non_sys
        } else {
            indices.clone()
        };

        if pool.len() == 1 {
            let entity = &self.entities[pool[0]];
            let pub_label = entity.publisher.as_deref().unwrap_or(dir_seg);
            return Some(SoftwareAttribution {
                software_id: entity.software_id.clone(),
                display_name: entity.display_name.clone(),
                publisher: entity.publisher.clone(),
                source_kind: entity.install_kind,
                confidence: AttributionConfidence::PublisherContainer,
                reason: format!(
                    "匹配已安装程序 '{}' 的发行商容器目录（发行商：{}）",
                    entity.display_name, pub_label
                ),
            });
        }

        // Multiple installed products from ONE unique publisher (e.g. JetBrains -> PyCharm + RustRover):
        // attribute as a publisher-level container without falsely pinning to a single arbitrary product.
        let pub_display = self
            .publisher_display_names
            .get(&key)
            .cloned()
            .unwrap_or_else(|| dir_seg.to_string());
        let mut app_names: Vec<&str> = pool
            .iter()
            .map(|&i| self.entities[i].display_name.as_str())
            .collect();
        app_names.sort_unstable();
        app_names.dedup();
        let preview = if app_names.len() > 3 {
            format!(
                "{} 等 {} 款应用",
                app_names[..3].join("、"),
                app_names.len()
            )
        } else {
            app_names.join("、")
        };
        let source_kind = if pool
            .iter()
            .any(|&i| self.entities[i].install_kind == SoftwareInstallKind::Win32)
        {
            SoftwareInstallKind::Win32
        } else {
            self.entities[pool[0]].install_kind
        };

        Some(SoftwareAttribution {
            software_id: format!("publisher:{key}"),
            display_name: pub_display.clone(),
            publisher: Some(pub_display.clone()),
            source_kind,
            confidence: AttributionConfidence::PublisherContainer,
            reason: format!(
                "匹配发行商 '{}' 的共享应用数据容器（本机关联：{}）",
                pub_display, preview
            ),
        })
    }

    /// Resolves tie-breaking within a single confidence tier (Spec 04 §5.3.3):
    /// `prefix_len DESC` -> `!is_system_component` -> `!install_dirs.is_empty()`.
    /// If multiple distinct entities still tie completely, returns `None` ("宁缺毋滥").
    fn resolve_unique_winner(&self, candidates: &[(usize, usize)]) -> Option<usize> {
        if candidates.is_empty() {
            return None;
        }
        let mut best_rank: Option<(usize, bool, bool)> = None;
        let mut winners: Vec<usize> = Vec::new();

        for &(idx, prefix_len) in candidates {
            let entity = &self.entities[idx];
            let rank = (
                prefix_len,
                !entity.is_system_component,
                !entity.install_dirs.is_empty(),
            );
            match best_rank {
                None => {
                    best_rank = Some(rank);
                    winners.clear();
                    winners.push(idx);
                }
                Some(cur) if rank > cur => {
                    best_rank = Some(rank);
                    winners.clear();
                    winners.push(idx);
                }
                Some(cur) if rank == cur && !winners.contains(&idx) => {
                    winners.push(idx);
                }
                _ => {}
            }
        }

        if winners.len() == 1 {
            Some(winners[0])
        } else {
            None
        }
    }

    /// Computes positive software attribution across an entire [`DirectoryTree`] while strictly
    /// obeying the 6-level priority hierarchy (Spec 04 §5.1):
    /// 1. `YamlRule` (skipped)
    /// 2. `StructuralFingerprint` (skipped)
    /// 3. `OrphanLeftover` (skipped)
    /// 4. `StructuralContainer` (skipped, traversal continues into children)
    /// 5. `ProtectedBlacklist` & `NtfsMeta` (skipped; only direct `%LOCALAPPDATA%\Packages\<Family>`
    ///    is allowed Tier 1 Appx attribution while remaining `LocalAppDataPackages`-protected)
    /// 6. `InstalledSoftwareAttribution` (only unmatched directory nodes)
    pub fn attribute_tree(
        &self,
        tree: &DirectoryTree,
        env: &EnvContext,
        blacklist: &ProtectedBlacklist,
        classification: Option<&TreeClassification>,
    ) -> HashMap<NodeId, SoftwareAttribution> {
        let mut out = HashMap::new();
        if tree.is_empty() || self.entities.is_empty() {
            return out;
        }

        let classified_nodes: HashSet<NodeId> = classification
            .map(|cls| cls.items.iter().map(|i| i.node_id).collect())
            .unwrap_or_default();

        let containers = resolve_attribution_containers(env);
        let mut container_ancestors: HashSet<String> = HashSet::new();
        for c in &containers {
            container_ancestors.insert(c.norm_root.clone());
            insert_strict_ancestors(&c.norm_root, &mut container_ancestors);
        }

        let mut path_buf = String::with_capacity(260);
        let mut stack: Vec<(NodeId, usize)> = vec![(tree.root_id(), 0)];

        while let Some((id, base_len)) = stack.pop() {
            let Some(node) = tree.get(id) else {
                continue;
            };
            if !node.is_dir || node.is_meta || node.is_name_surrogate_reparse() {
                continue;
            }

            path_buf.truncate(base_len);
            if base_len > 0 && !path_buf.ends_with('\\') {
                path_buf.push('\\');
            }
            path_buf.push_str(&node.name);
            let cur_len = path_buf.len();

            if node.parent.is_none() {
                push_dir_children(tree, id, cur_len, &mut stack);
                continue;
            }

            let norm = normalize_path_for_hash(&path_buf);

            // Check whether any descendant of `norm` could ever match Tier 1/2/3.
            let container_match = match_most_specific_container(&norm, &containers);
            let can_have_matching_descendant = container_ancestors.contains(&norm)
                || self.install_dir_ancestors.contains(&norm)
                || matches!(
                    &container_match,
                    Some((AttributionContainerClass::AppContainer, segs)) if segs.len() == 1
                );

            // Level 1–3: already classified by YAML rule, structural fingerprint, or orphan.
            if classified_nodes.contains(&id) {
                if can_have_matching_descendant && !blacklist.is_protected_subtree_pruned(&path_buf)
                {
                    push_dir_children(tree, id, cur_len, &mut stack);
                }
                continue;
            }

            // Level 4: structural container shell (`C:\Users`, `AppData`, `Program Files`, etc.).
            if blacklist.classify_structural_container(&path_buf).is_some() {
                if can_have_matching_descendant {
                    push_dir_children(tree, id, cur_len, &mut stack);
                }
                continue;
            }

            // Level 5: ProtectedBlacklist (`C:\Windows`, `Windows.old`, `WindowsApps`, `OneDrive`, `WSL`, etc.).
            if let Some(protected_kind) = blacklist.check_delete_forbidden(&path_buf) {
                if protected_kind == ProtectedPathKind::LocalAppDataPackages {
                    let is_packages_root = containers.iter().any(|c| {
                        c.class == AttributionContainerClass::AppxPackages && c.norm_root == norm
                    });
                    if is_packages_root {
                        // Descend 1 level into `%LOCALAPPDATA%\Packages` to check Appx package dirs.
                        push_dir_children(tree, id, cur_len, &mut stack);
                    } else if let Some((AttributionContainerClass::AppxPackages, segs)) =
                        &container_match
                    {
                        if segs.len() == 1 {
                            if let Some(attr) = self.match_directory_norm(&norm, &containers) {
                                out.insert(id, attr);
                            }
                        }
                    }
                }
                continue;
            }

            // Level 6: Positive InstalledSoftwareAttribution on unmatched non-protected directories.
            let matched = self.match_directory_norm(&norm, &containers);
            let hit_exact_path = matched
                .as_ref()
                .is_some_and(|a| a.confidence == AttributionConfidence::ExactPath);
            if let Some(attr) = matched {
                out.insert(id, attr);
            }

            // Descend only when descendants can yield new attributions:
            // - After an `ExactPath` hit, avoid bloating memory with hundreds of internal app subdirs;
            //   only descend if another installed entity's `install_dir` is nested underneath.
            // - Otherwise descend whenever `can_have_matching_descendant` holds (e.g. depth-1 vendor
            //   container -> depth-2 `Vendor\App`, or ancestor of a custom `install_dir`).
            let should_descend = if hit_exact_path {
                self.install_dir_ancestors.contains(&norm)
            } else {
                can_have_matching_descendant
            };
            if should_descend {
                push_dir_children(tree, id, cur_len, &mut stack);
            }
        }

        out
    }
}

fn push_dir_children(
    tree: &DirectoryTree,
    dir_id: NodeId,
    cur_len: usize,
    stack: &mut Vec<(NodeId, usize)>,
) {
    let mut children: Vec<NodeId> = tree
        .children(dir_id)
        .filter(|&cid| tree.get(cid).is_some_and(|n| n.is_dir))
        .collect();
    children.reverse();
    for cid in children {
        stack.push((cid, cur_len));
    }
}

#[derive(Debug, Clone)]
struct NormalizedWin32Record {
    primary_registry_key: String,
    display_name: String,
    compact_display_name: String,
    publisher: Option<String>,
    install_dirs: Vec<String>,
    is_system_component: bool,
    display_icon_path: Option<String>,
    display_icon_index: i32,
    all_display_names: Vec<String>,
    all_non_guid_keys: Vec<String>,
    all_publishers: Vec<String>,
}

/// Parses a Windows `DisplayIcon` registry string into `(local_file_path, signed_icon_index)`.
///
/// Examples:
/// - `"C:\Program Files\App\app.exe",0` -> `Some(("C:\Program Files\App\app.exe", 0))`
/// - `"C:\Program Files\App\app.dll",-101` -> `Some(("C:\Program Files\App\app.dll", -101))`
/// - `C:\Tools\Foo, Bar\tool.exe, 2` -> `Some(("C:\Tools\Foo, Bar\tool.exe", 2))`
/// - `\\server\share\app.exe,0` -> `None` (UNC rejected)
/// - `@%SystemRoot%\System32\shell32.dll,-1` -> `None` (indirect resource rejected)
pub fn parse_display_icon_spec(raw: &str) -> Option<(String, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_indirect_resource_string(trimmed) {
        return None;
    }

    let (raw_path, index): (&str, i32) = if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some(close_idx) = after_open.find('"') {
            let quoted_path = after_open[..close_idx].trim();
            let tail = after_open[close_idx + 1..].trim();
            let parsed_idx = if let Some(rest) = tail.strip_prefix(',') {
                rest.trim().trim_matches('"').parse::<i32>().unwrap_or(0)
            } else {
                0
            };
            (quoted_path, parsed_idx)
        } else {
            (after_open.trim_matches('"').trim(), 0)
        }
    } else if let Some((prefix, suffix)) = trimmed.rsplit_once(',') {
        let suffix_clean = suffix.trim().trim_matches('"');
        if let Ok(parsed_idx) = suffix_clean.parse::<i32>() {
            (prefix.trim().trim_matches('"'), parsed_idx)
        } else {
            (trimmed.trim_matches('"'), 0)
        }
    } else {
        (trimmed, 0)
    };

    let unified = raw_path.trim().replace('/', "\\");
    if unified.is_empty() || unified.starts_with(r"\\") || unified.contains('\0') {
        return None;
    }

    let bytes = unified.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    if unified.ends_with('\\') {
        return None;
    }

    let drive_upper = (bytes[0] as char).to_ascii_uppercase();
    let mut normalized = String::with_capacity(unified.len());
    normalized.push(drive_upper);
    normalized.push(':');
    let mut prev_slash = false;
    for ch in unified[2..].chars() {
        if ch == '\\' {
            if !prev_slash {
                normalized.push('\\');
                prev_slash = true;
            }
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }
    if normalized.len() < 4 || normalized.ends_with('\\') {
        return None;
    }

    Some((normalized, index))
}

fn merge_win32_entries(entries: &[UninstallEntry]) -> Vec<NormalizedWin32Record> {
    let mut ordered: Vec<&UninstallEntry> = entries.iter().collect();
    ordered.sort_by(|a, b| {
        let a_rank = win32_entry_priority(a);
        let b_rank = win32_entry_priority(b);
        b_rank
            .cmp(&a_rank)
            .then_with(|| {
                a.registry_key
                    .to_ascii_lowercase()
                    .cmp(&b.registry_key.to_ascii_lowercase())
            })
            .then_with(|| {
                a.display_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.as_deref().unwrap_or("").to_ascii_lowercase())
            })
    });

    let mut merged: Vec<NormalizedWin32Record> = Vec::new();

    for entry in ordered {
        let clean_display = entry
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_indirect_resource_string(s))
            .map(str::to_string);

        let clean_key = entry.registry_key.trim();
        let display_name = match clean_display {
            Some(d) => d,
            None if !clean_key.is_empty() && !is_guid_like(clean_key) => clean_key.to_string(),
            None => continue,
        };

        let compact_display_name = compact_identifier(&display_name);
        let publisher = entry
            .publisher
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_indirect_resource_string(s))
            .map(str::to_string);

        let mut dirs: Vec<String> = Vec::new();
        if let Some(loc) = &entry.install_location {
            if let Some(dir) = extract_attribution_install_dir(loc, false) {
                dirs.push(dir);
            }
        }
        if let Some(icon) = &entry.display_icon {
            if let Some(dir) = extract_attribution_install_dir(icon, true) {
                dirs.push(dir);
            }
        }
        if let Some(uninst) = &entry.uninstall_string {
            if let Some(dir) = extract_attribution_install_dir(uninst, true) {
                dirs.push(dir);
            }
        }
        let install_dirs = normalize_entity_install_dirs(dirs);

        let parsed_icon = entry
            .display_icon
            .as_deref()
            .and_then(parse_display_icon_spec);
        let (display_icon_path, display_icon_index) = match parsed_icon {
            Some((p, idx)) => (Some(p), idx),
            None => (None, 0),
        };

        // Find all existing merged records that intersect by `install_dirs` (exact OR nested
        // parent/child with corroborating app-name prefix, e.g. `WorkBuddy` and `WorkBuddy AI 5.12.3`
        // pointing at the same app folder or its immediate subfolder) OR match exact
        // `compact_display_name`.
        let matching_indices: Vec<usize> = merged
            .iter()
            .enumerate()
            .filter_map(|(i, existing)| {
                let same_name = !compact_display_name.is_empty()
                    && existing.compact_display_name == compact_display_name;
                let exact_dir_overlap = install_dirs
                    .iter()
                    .any(|d| existing.install_dirs.contains(d));
                let nested_dir_same_family = !exact_dir_overlap
                    && !compact_display_name.is_empty()
                    && !existing.compact_display_name.is_empty()
                    && (compact_display_name.starts_with(&existing.compact_display_name)
                        || existing
                            .compact_display_name
                            .starts_with(&compact_display_name))
                    && install_dirs.iter().any(|d| {
                        existing
                            .install_dirs
                            .iter()
                            .any(|ed| is_exact_or_under(d, ed) || is_exact_or_under(ed, d))
                    });
                (same_name || exact_dir_overlap || nested_dir_same_family).then_some(i)
            })
            .collect();

        if matching_indices.is_empty() {
            let mut all_non_guid_keys = Vec::new();
            if !clean_key.is_empty() && !is_guid_like(clean_key) {
                all_non_guid_keys.push(clean_key.to_string());
            }
            let all_publishers = publisher.iter().cloned().collect();
            merged.push(NormalizedWin32Record {
                primary_registry_key: clean_key.to_string(),
                display_name: display_name.clone(),
                compact_display_name,
                publisher,
                install_dirs,
                is_system_component: entry.is_system_component,
                display_icon_path,
                display_icon_index,
                all_display_names: vec![display_name],
                all_non_guid_keys,
                all_publishers,
            });
        } else {
            let primary_idx = matching_indices[0];
            // Transitive merge if this entry bridges two previously separate records.
            for &other_idx in matching_indices[1..].iter().rev() {
                let other = merged.remove(other_idx);
                let target = &mut merged[primary_idx];
                target.is_system_component &= other.is_system_component;
                if target.publisher.is_none() {
                    target.publisher = other.publisher;
                }
                if target.display_icon_path.is_none() && other.display_icon_path.is_some() {
                    target.display_icon_path = other.display_icon_path;
                    target.display_icon_index = other.display_icon_index;
                }
                target.install_dirs.extend(other.install_dirs);
                target.all_display_names.extend(other.all_display_names);
                target.all_non_guid_keys.extend(other.all_non_guid_keys);
                target.all_publishers.extend(other.all_publishers);
            }
            let target = &mut merged[primary_idx];
            target.is_system_component &= entry.is_system_component;
            if target.publisher.is_none() {
                target.publisher = publisher.clone();
            }
            if target.display_icon_path.is_none() && display_icon_path.is_some() {
                target.display_icon_path = display_icon_path;
                target.display_icon_index = display_icon_index;
            }
            target.install_dirs.extend(install_dirs);
            target.install_dirs =
                normalize_entity_install_dirs(std::mem::take(&mut target.install_dirs));
            if !target.all_display_names.contains(&display_name) {
                target.all_display_names.push(display_name);
            }
            if !clean_key.is_empty()
                && !is_guid_like(clean_key)
                && !target
                    .all_non_guid_keys
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(clean_key))
            {
                target.all_non_guid_keys.push(clean_key.to_string());
            }
            if let Some(p) = publisher {
                if !target
                    .all_publishers
                    .iter()
                    .any(|ep| ep.eq_ignore_ascii_case(&p))
                {
                    target.all_publishers.push(p);
                }
            }
        }
    }

    merged
}

fn win32_entry_priority(entry: &UninstallEntry) -> (bool, bool, bool, bool, u8) {
    let has_display = entry
        .display_name
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && !is_indirect_resource_string(s));
    let has_install_loc = entry
        .install_location
        .as_deref()
        .and_then(|s| extract_attribution_install_dir(s, false))
        .is_some();
    let has_publisher = entry
        .publisher
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let source_rank = match entry.source {
        UninstallSource::Hklm64 => 4,
        UninstallSource::Hkcu => 3,
        UninstallSource::HkuUser => 2,
        UninstallSource::Hklm32 => 1,
    };
    (
        !entry.is_system_component,
        has_display,
        has_install_loc,
        has_publisher,
        source_rank,
    )
}

fn deduplicate_appx_entries(entries: &[AppxPackageEntry]) -> Vec<AppxPackageEntry> {
    let mut ordered: Vec<&AppxPackageEntry> = entries.iter().collect();
    ordered.sort_by(|a, b| {
        let a_rank = appx_entry_priority(a);
        let b_rank = appx_entry_priority(b);
        b_rank.cmp(&a_rank).then_with(|| {
            a.package_family_name
                .to_ascii_lowercase()
                .cmp(&b.package_family_name.to_ascii_lowercase())
        })
    });

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for entry in ordered {
        let fam = entry.package_family_name.trim().to_ascii_lowercase();
        if fam.is_empty() || !seen.insert(fam) {
            continue;
        }
        out.push(entry.clone());
    }
    out
}

fn appx_entry_priority(entry: &AppxPackageEntry) -> (u8, bool, bool) {
    let source_rank = match entry.source {
        AppxSource::UserRepository => 3,
        AppxSource::AllUserStore => 2,
        AppxSource::InboxStore => 1,
    };
    let has_display = entry
        .display_name
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && !is_indirect_resource_string(s));
    let has_install_loc = entry
        .install_location
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    (source_rank, has_display, has_install_loc)
}

fn extract_attribution_install_dir(raw: &str, may_have_args: bool) -> Option<String> {
    let dir = extract_dir_from_registry_value(raw, may_have_args)?;
    if is_unsuitable_attribution_install_dir(&dir) {
        return None;
    }
    Some(dir)
}

/// Filters out overly broad roots, OS directories, and installer cache paths (such as WiX/Burn
/// `ProgramData\Package Cache\{guid}` or `AppData\Local\Temp`) that must never be indexed as an
/// app's own `install_dir`.
fn is_unsuitable_attribution_install_dir(norm_dir: &str) -> bool {
    if is_too_broad_install_dir(norm_dir) {
        return true;
    }
    let after_drive = norm_dir.get(3..).unwrap_or("");
    if after_drive == "windows"
        || after_drive.starts_with("windows\\")
        || after_drive == "programdata\\package cache"
        || after_drive.starts_with("programdata\\package cache\\")
        || after_drive == "temp"
        || after_drive.starts_with("temp\\")
    {
        return true;
    }
    let segs: Vec<&str> = norm_dir.split('\\').collect();
    if segs.len() >= 5 && segs[1] == "users" && segs[3] == "appdata" && segs[4] == "local" {
        if segs.len() == 6 && matches!(segs[5], "programs" | "packages" | "temp" | "squirreltemp") {
            return true;
        }
        if segs.len() >= 6 && matches!(segs[5], "temp" | "squirreltemp") {
            return true;
        }
    }
    false
}

/// Deduplicates `install_dirs` for a single entity, pruning strict subdirectories when a parent
/// `install_dir` is already present (e.g. `foo\bin` is redundant when `foo` is already indexed).
fn normalize_entity_install_dirs(mut dirs: Vec<String>) -> Vec<String> {
    dirs.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    dirs.dedup();
    let mut kept: Vec<String> = Vec::with_capacity(dirs.len());
    for dir in dirs {
        if !kept.iter().any(|anc| is_exact_or_under(&dir, anc)) {
            kept.push(dir);
        }
    }
    kept.sort();
    kept
}

fn resolve_attribution_containers(env: &EnvContext) -> Vec<ContainerSpec> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |raw: &str, class: AttributionContainerClass| {
        let norm = normalize_path_for_hash(raw);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(ContainerSpec {
                norm_root: norm,
                class,
            });
        }
    };

    if let Some(local) = env.get("LOCALAPPDATA") {
        push(
            &format!(r"{local}\Packages"),
            AttributionContainerClass::AppxPackages,
        );
        push(
            &format!(r"{local}\Programs"),
            AttributionContainerClass::AppContainer,
        );
        push(local, AttributionContainerClass::AppContainer);
    }
    if let Some(roaming) = env.get("APPDATA") {
        push(roaming, AttributionContainerClass::AppContainer);
    }
    if let Some(profile) = env.get("USERPROFILE") {
        push(
            &format!(r"{profile}\AppData\LocalLow"),
            AttributionContainerClass::AppContainer,
        );
        push(
            &format!(r"{profile}\Documents"),
            AttributionContainerClass::Documents,
        );
    }
    if let Some(program_data) = env.get("PROGRAMDATA") {
        push(program_data, AttributionContainerClass::AppContainer);
    }
    if let Some(pf) = env.get("PROGRAMFILES") {
        push(pf, AttributionContainerClass::AppContainer);
    }
    if let Some(pf86) = env.get("PROGRAMFILES(X86)") {
        push(pf86, AttributionContainerClass::AppContainer);
    }

    // Longest root first so `AppData\Local\Programs` beats `AppData\Local` and
    // `AppData\Local\Packages` beats `AppData\Local`.
    out.sort_by_key(|a| std::cmp::Reverse(a.norm_root.len()));
    out
}

fn match_most_specific_container<'a>(
    norm: &'a str,
    containers: &[ContainerSpec],
) -> Option<(AttributionContainerClass, Vec<&'a str>)> {
    for c in containers {
        if let Some(rest) = norm
            .strip_prefix(&c.norm_root)
            .and_then(|r| r.strip_prefix('\\'))
        {
            if !rest.is_empty() {
                let segs: Vec<&str> = rest.split('\\').collect();
                return Some((c.class, segs));
            }
        }
    }
    None
}

fn insert_strict_ancestors(norm_path: &str, out: &mut HashSet<String>) {
    let mut cur = norm_path;
    while let Some((parent, _)) = cur.rsplit_once('\\') {
        if parent.is_empty() {
            break;
        }
        out.insert(parent.to_string());
        if parent.len() <= 2 {
            break;
        }
        cur = parent;
    }
}

fn push_unique(map: &mut HashMap<String, Vec<usize>>, key: String, idx: usize) {
    let list = map.entry(key).or_default();
    if !list.contains(&idx) {
        list.push(idx);
    }
}

fn allocate_unique_id(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for suffix in 2usize.. {
        let candidate = format!("{base}-{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!()
}

fn sanitize_software_id_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_dash = false;
        } else if matches!(ch, '-' | '_' | '.' | ' ') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn is_valid_strong_key(compact: &str) -> bool {
    if compact.is_empty() || is_stopword(compact) || is_version_or_arch_token(compact) {
        return false;
    }
    if matches!(compact, "qq" | "uv") {
        return true;
    }
    let char_count = compact.chars().count();
    if compact.is_ascii() {
        char_count >= 3
    } else {
        char_count >= 2
    }
}

/// Computes a version/arch-stripped compact name (e.g. `"7-Zip 24.08 (x64)"` -> `"7zip"`,
/// `"Python 3.12.4"` -> `"python"`).
fn version_stripped_compact(input: &str) -> String {
    let stripped = strip_parenthetical_and_version_noise(input);
    let mut out = String::new();
    for raw_word in stripped.split(|c: char| !c.is_alphanumeric()) {
        if raw_word.is_empty() {
            continue;
        }
        let lower = raw_word.to_lowercase();
        if is_version_or_arch_token(&lower) || lower == "version" {
            continue;
        }
        out.push_str(&lower);
    }
    out
}

fn insert_app_name_keys(raw: &str, out: &mut HashSet<String>) {
    let exact = compact_identifier(raw);
    if is_valid_strong_key(&exact) {
        out.insert(exact);
    }
    let stripped = version_stripped_compact(raw);
    if is_valid_strong_key(&stripped) {
        out.insert(stripped);
    }
}

fn insert_segment_strong_key(seg: &str, out: &mut HashSet<String>) {
    if is_generic_container_segment(seg) || is_broad_os_or_driver_dir(seg) {
        return;
    }
    insert_app_name_keys(seg, out);
}

fn extract_lookup_keys_for_segment(seg: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let exact = compact_identifier(seg);
    if is_valid_strong_key(&exact) {
        keys.push(exact);
    }
    let stripped = version_stripped_compact(seg);
    if is_valid_strong_key(&stripped) && !keys.contains(&stripped) {
        keys.push(stripped);
    }
    keys
}

fn extract_install_leaf_and_vendor(norm_dir: &str) -> Option<(&str, Option<&str>)> {
    let segs: Vec<&str> = norm_dir.split('\\').collect();
    let leaf = *segs.last()?;
    if is_generic_container_segment(leaf) {
        return None;
    }
    let vendor_parent = segs
        .len()
        .checked_sub(2)
        .map(|i| segs[i])
        .filter(|&p| !p.ends_with(':') && !is_generic_container_segment(p));
    Some((leaf, vendor_parent))
}

fn normalize_publisher_core(raw: &str) -> String {
    let stripped = strip_parenthetical_and_version_noise(raw);
    let mut out = String::new();
    for raw_word in stripped.split(|c: char| !c.is_alphanumeric()) {
        if raw_word.is_empty() {
            continue;
        }
        let lower = raw_word.to_lowercase();
        if is_publisher_legal_suffix(&lower) || is_version_or_arch_token(&lower) {
            continue;
        }
        out.push_str(&lower);
    }
    out
}

fn insert_vendor_keys(raw: &str, out: &mut HashSet<String>) {
    let exact = compact_identifier(raw);
    if is_valid_strong_key(&exact) {
        out.insert(exact);
    }
    let core = normalize_publisher_core(raw);
    if is_valid_strong_key(&core) {
        out.insert(core);
    }
    for tok in extract_significant_tokens(raw) {
        if !is_publisher_legal_suffix(&tok) && is_valid_strong_key(&tok) {
            out.insert(tok);
        }
    }
}

fn extract_vendor_lookup_keys(seg: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let exact = compact_identifier(seg);
    if is_valid_strong_key(&exact) {
        keys.push(exact);
    }
    let core = normalize_publisher_core(seg);
    if is_valid_strong_key(&core) && !keys.contains(&core) {
        keys.push(core);
    }
    keys
}

fn is_publisher_legal_suffix(word: &str) -> bool {
    matches!(
        word,
        "inc"
            | "incorporated"
            | "llc"
            | "ltd"
            | "limited"
            | "corp"
            | "corporation"
            | "co"
            | "company"
            | "gmbh"
            | "ag"
            | "sa"
            | "bv"
            | "nv"
            | "plc"
            | "pty"
            | "sro"
            | "s"
            | "r"
            | "o"
            | "software"
            | "technologies"
            | "technology"
            | "systems"
            | "group"
            | "holdings"
            | "international"
            | "interactive"
            | "entertainment"
            | "labs"
            | "studio"
            | "studios"
            | "foundation"
            | "shenzhen"
            | "beijing"
            | "shanghai"
            | "hangzhou"
            | "guangzhou"
            | "china"
    )
}

fn is_excluded_publisher_key(key: &str) -> bool {
    matches!(
        key,
        "microsoft"
            | "windows"
            | "commonfiles"
            | "nvidia"
            | "nvidiacorporation"
            | "amd"
            | "ati"
            | "intel"
            | "intelcorporation"
            | "realtek"
            | "qualcomm"
            | "broadcom"
            | "asus"
            | "msi"
            | "lenovo"
            | "dell"
            | "hp"
            | "hewlettpackard"
            | "logitech"
            | "razer"
            | "corsair"
            | "unknown"
            | "default"
    )
}

fn is_broad_os_or_driver_dir(seg_lower: &str) -> bool {
    matches!(
        seg_lower,
        "microsoft"
            | "windows"
            | "windowsapps"
            | "common files"
            | "nvidia"
            | "nvidia corporation"
            | "amd"
            | "ati"
            | "intel"
            | "realtek"
            | "qualcomm"
            | "broadcom"
            | "asus"
            | "msi"
            | "lenovo"
            | "dell"
            | "hp"
            | "hewlett-packard"
            | "logitech"
            | "razer"
            | "corsair"
            | "temp"
            | "tmp"
            | "cache"
            | "logs"
            | "crashdumps"
            | "d3dscache"
            | "fontcache"
            | "diagnostics"
            | "elevateddiagnostics"
            | "squirreltemp"
            | "package cache"
            | "packages"
            | "programs"
            | "internet explorer"
            | "windows nt"
            | "windows defender"
            | "windowspowershell"
            | "reference assemblies"
    )
}

fn is_generic_documents_folder(seg_lower: &str) -> bool {
    if seg_lower.starts_with("my ") || seg_lower.starts_with("我的") {
        return true;
    }
    matches!(
        seg_lower,
        "windows"
            | "custom office templates"
            | "default"
            | "downloads"
            | "music"
            | "pictures"
            | "videos"
            | "desktop"
            | "public"
            | "temp"
            | "tmp"
            | "backup"
            | "backups"
            | "projects"
            | "project"
            | "workspace"
            | "workspaces"
            | "work"
            | "notes"
            | "docs"
            | "documents"
            | "files"
            | "data"
            | "scans"
            | "screenshots"
            | "recordings"
            | "templates"
            | "feedbackhub"
            | "powershell"
            | "windowspowershell"
            | "iisexpress"
            | "fax"
            | "scanned documents"
    )
}

/// Infers a default 8-domain [`RuleCategory`] for an installed software entity.
///
/// Third-party unrecognized apps default to `RuleCategory::Office` (never `RuleCategory::System`)
/// so `include_system = false` views never accidentally hide third-party user applications.
pub(crate) fn infer_software_category(
    display_name: &str,
    publisher: Option<&str>,
    package_name: Option<&str>,
    is_system_component: bool,
) -> RuleCategory {
    if is_system_component {
        return RuleCategory::System;
    }

    let mut haystack = display_name.to_ascii_lowercase();
    if let Some(p) = publisher {
        haystack.push(' ');
        haystack.push_str(&p.to_ascii_lowercase());
    }
    if let Some(pkg) = package_name {
        haystack.push(' ');
        haystack.push_str(&pkg.to_ascii_lowercase());
    }

    if contains_any(
        &haystack,
        &[
            "ollama",
            "cursor",
            "windsurf",
            "trae",
            "claude",
            "chatgpt",
            "lm studio",
            "lmstudio",
            "comfyui",
            "anythingllm",
            "cherry studio",
            "chatbox",
            "stability matrix",
            "huggingface",
            "antigravity",
            "deepseek",
            "doubao",
            "kimi",
        ],
    ) {
        return RuleCategory::Ai;
    }

    if contains_any(
        &haystack,
        &[
            "google chrome",
            "microsoft edge",
            "firefox",
            "brave",
            "vivaldi",
            "opera",
            "qqbrowser",
            "qq浏览器",
            "360se",
            "360chrome",
            "360安全浏览器",
            "360极速浏览器",
            "sogouexplorer",
            "搜狗高速浏览器",
            "arc browser",
            "tor browser",
            "waterfox",
            "librewolf",
        ],
    ) {
        return RuleCategory::Browser;
    }

    if contains_any(
        &haystack,
        &[
            "wechat",
            "weixin",
            "微信",
            "wxwork",
            "wecom",
            "企业微信",
            "tencent qq",
            "tim",
            "dingtalk",
            "钉钉",
            "feishu",
            "lark",
            "飞书",
            "telegram",
            "discord",
            "slack",
            "microsoft teams",
            "zoom",
            "wemeet",
            "腾讯会议",
            "skype",
            "whatsapp",
            "signal",
        ],
    ) || haystack.trim() == "qq"
    {
        return RuleCategory::Social;
    }

    if contains_any(
        &haystack,
        &[
            "steam",
            "epic games",
            "battle.net",
            "blizzard",
            "wegame",
            "hoyoplay",
            "mihoyo",
            "cognosphere",
            "riot client",
            "ea app",
            "ubisoft",
            "gog galaxy",
            "xbox",
            "jianying",
            "剪映",
            "capcut",
            "adobe",
            "premiere",
            "photoshop",
            "after effects",
            "davinci",
            "blender",
            "obs studio",
            "potplayer",
            "vlc",
            "spotify",
            "cloudmusic",
            "网易云音乐",
            "qqmusic",
            "qq音乐",
            "bilibili",
            "哔哩哔哩",
            "mumu",
            "bluestacks",
            "ldplayer",
            "雷电模拟器",
            "爱奇艺",
            "优酷",
            "腾讯视频",
        ],
    ) {
        return RuleCategory::Entertainment;
    }

    if contains_any(
        &haystack,
        &[
            "visual studio",
            "vs code",
            "vscode",
            "jetbrains",
            "intellij",
            "pycharm",
            "webstorm",
            "goland",
            "clion",
            "rider",
            "rustrover",
            "datagrip",
            "android studio",
            "docker",
            "podman",
            "git ",
            "github",
            "node.js",
            "nodejs",
            "python",
            "anaconda",
            "miniconda",
            "rustup",
            "golang",
            "openjdk",
            "java se",
            "jdk",
            ".net sdk",
            "cmake",
            "llvm",
            "vmware",
            "virtualbox",
            "postman",
            "apifox",
            "dbeaver",
            "navicat",
            "postgresql",
            "postgres",
            "pgadmin",
            "mysql",
            "mariadb",
            "mongodb",
            "redis",
            "sqlite",
            "heidisql",
            "ida pro",
            "hex-rays",
            "ghidra",
            "x64dbg",
            "cheat engine",
            "insomnia",
            "mingw",
            "msys",
            "cygwin",
            "scoop",
            "chocolatey",
            "qemu",
            "vagrant",
            "terraform",
            "kubectl",
            "helm",
            "winscp",
            "putty",
            "mobaxterm",
            "xshell",
            "finalshell",
            "unity",
            "unreal engine",
            "flutter",
            "vcpkg",
            "powershell",
            "windows terminal",
            "wireshark",
            "fiddler",
            "sublime text",
            "notepad++",
        ],
    ) {
        return RuleCategory::Dev;
    }

    if contains_any(
        &haystack,
        &[
            "microsoft 365",
            "microsoft office",
            "outlook",
            "onenote",
            "wps",
            "kingsoft",
            "金山",
            "thunderbird",
            "foxmail",
            "notion",
            "yuque",
            "语雀",
            "obsidian",
            "typora",
            "xmind",
            "baidunetdisk",
            "百度网盘",
            "aliyundrive",
            "adrive",
            "阿里云盘",
            "quarkclouddrive",
            "夸克网盘",
            "dropbox",
            "google drive",
            "icloud",
            "onedrive",
            "libreoffice",
            "evernote",
        ],
    ) {
        return RuleCategory::Office;
    }

    if contains_any(
        &haystack,
        &[
            "visual c++",
            "redistributable",
            "directx",
            "nvidia",
            "amd software",
            "intel(r)",
            "realtek",
            "driver",
            "webview2",
            "windows sdk",
            "defender",
            "huorong",
            "火绒",
            "kaspersky",
            "eset",
            "vanguard",
            "easyanticheat",
            "battleye",
        ],
    ) {
        return RuleCategory::System;
    }

    RuleCategory::Office
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

#[cfg(test)]
mod tests {
    use core_mft::{
        build_tree_from_mft, DataStream, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
    };

    use super::*;
    use crate::engine::CompiledRuleEngine;
    use crate::loader::RuleSet;
    use crate::orphan::OrphanConfig;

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

        fn add_file(&mut self, parent_frn: u64, name: &str, bytes: u64) -> u64 {
            let frn = self.next_frn;
            self.next_frn += 1;
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0x20,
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

    fn test_env() -> EnvContext {
        EnvContext::from_user_profile(r"C:\Users\Alice")
    }

    fn make_uninstall(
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
    fn deduplicates_win32_entries_across_hives_and_prefers_non_system_with_install_dir() {
        let mut sys_dup = make_uninstall(
            "{11111111-1111-1111-1111-111111111111}",
            UninstallSource::Hklm32,
            Some("Obsidian"),
            None,
            None,
        );
        sys_dup.is_system_component = true;

        let primary = make_uninstall(
            "Obsidian",
            UninstallSource::Hkcu,
            Some("Obsidian"),
            Some("Dynalist Inc."),
            Some(r"C:\Users\Alice\AppData\Local\Programs\Obsidian"),
        );

        let inv = InstalledSoftwareInventory::from_entries(vec![sys_dup, primary], vec![]);
        let index = SoftwareAttributionIndex::build(&inv);

        assert_eq!(index.entities().len(), 1);
        let entity = &index.entities()[0];
        assert_eq!(entity.software_id, "win32:obsidian");
        assert_eq!(entity.display_name, "Obsidian");
        assert_eq!(entity.publisher.as_deref(), Some("Dynalist Inc."));
        assert!(!entity.is_system_component);
        assert_eq!(
            entity.install_dirs,
            vec![r"c:\users\alice\appdata\local\programs\obsidian".to_string()]
        );
    }

    #[test]
    fn matches_exact_path_strong_name_vendor_app_and_publisher_container() {
        let env = test_env();
        let inv = InstalledSoftwareInventory::from_entries(
            vec![
                make_uninstall(
                    "Obsidian",
                    UninstallSource::Hkcu,
                    Some("Obsidian"),
                    Some("Dynalist Inc."),
                    Some(r"C:\Users\Alice\AppData\Local\Programs\Obsidian"),
                ),
                make_uninstall(
                    "WeMeet",
                    UninstallSource::Hklm64,
                    Some("WeMeet"),
                    Some("Tencent Technology (Shenzhen) Company Limited"),
                    Some(r"C:\Program Files (x86)\Tencent\WeMeet"),
                ),
                make_uninstall(
                    "PyCharm",
                    UninstallSource::Hklm64,
                    Some("PyCharm 2024.3"),
                    Some("JetBrains s.r.o."),
                    Some(r"C:\Program Files\JetBrains\PyCharm 2024.3"),
                ),
                make_uninstall(
                    "RustRover",
                    UninstallSource::Hklm64,
                    Some("RustRover 2024.3"),
                    Some("JetBrains s.r.o."),
                    Some(r"C:\Program Files\JetBrains\RustRover 2024.3"),
                ),
                make_uninstall(
                    "TencentQQ",
                    UninstallSource::Hklm32,
                    Some("QQ"),
                    Some("Tencent"),
                    Some(r"C:\Program Files\Tencent\QQNT"),
                ),
            ],
            vec![AppxPackageEntry {
                package_full_name: "CanonicalGroupLimited.Ubuntu_2204.3.63.0_x64__79rhkp1fndgsc"
                    .to_string(),
                package_name: "CanonicalGroupLimited.Ubuntu".to_string(),
                package_family_name: "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc".to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("Ubuntu".to_string()),
                install_location: None,
            }],
        );
        let index = SoftwareAttributionIndex::build(&inv);

        // Tier 1: ExactPath on install_dir and descendant
        let exact = index
            .match_directory_path(r"C:\Users\Alice\AppData\Local\Programs\Obsidian", &env)
            .expect("exact install dir should match");
        assert_eq!(exact.confidence, AttributionConfidence::ExactPath);
        assert_eq!(exact.display_name, "Obsidian");

        // Tier 1: ExactPath on Appx PackageFamilyName
        let appx = index
            .match_directory_path(
                r"C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc",
                &env,
            )
            .expect("appx family dir should match");
        assert_eq!(appx.confidence, AttributionConfidence::ExactPath);
        assert_eq!(appx.source_kind, SoftwareInstallKind::Appx);
        assert_eq!(appx.display_name, "Ubuntu");

        // Tier 2: StrongName depth-1 under AppData\Roaming
        let strong_roaming = index
            .match_directory_path(r"C:\Users\Alice\AppData\Roaming\Obsidian", &env)
            .expect("roaming folder should match strong name");
        assert_eq!(strong_roaming.confidence, AttributionConfidence::StrongName);
        assert_eq!(strong_roaming.display_name, "Obsidian");

        // Tier 2: StrongName depth-2 Vendor\App (`Tencent\WeMeet`)
        let vendor_app = index
            .match_directory_path(r"C:\Users\Alice\AppData\Roaming\Tencent\WeMeet", &env)
            .expect("Tencent\\WeMeet should match Vendor\\App");
        assert_eq!(vendor_app.confidence, AttributionConfidence::StrongName);
        assert_eq!(vendor_app.display_name, "WeMeet");

        // Tier 2: 2-char whitelist (`qq`)
        let qq_match = index
            .match_directory_path(r"C:\Users\Alice\AppData\Roaming\QQ", &env)
            .expect("QQ 2-char whitelist should match");
        assert_eq!(qq_match.confidence, AttributionConfidence::StrongName);
        assert_eq!(qq_match.display_name, "QQ");

        // Tier 2: Documents depth-1 exact app name (and generic folder rejected)
        let docs_app = index
            .match_directory_path(r"C:\Users\Alice\Documents\Obsidian", &env)
            .expect("Documents\\Obsidian should match");
        assert_eq!(docs_app.confidence, AttributionConfidence::StrongName);
        assert!(index
            .match_directory_path(r"C:\Users\Alice\Documents\Custom Office Templates", &env)
            .is_none());
        assert!(index
            .match_directory_path(r"C:\Users\Alice\Documents\JetBrains", &env)
            .is_none());

        // Tier 3: PublisherContainer under AppData\Local (unique publisher with multiple IDEs)
        let pub_hit = index
            .match_directory_path(r"C:\Users\Alice\AppData\Local\JetBrains", &env)
            .expect("JetBrains publisher container should match");
        assert_eq!(
            pub_hit.confidence,
            AttributionConfidence::PublisherContainer
        );
        assert_eq!(pub_hit.display_name, "JetBrains s.r.o.");

        // Excluded broad publisher / OS folders must never match
        assert!(index
            .match_directory_path(r"C:\Users\Alice\AppData\Local\Microsoft", &env)
            .is_none());
    }

    #[test]
    fn tie_breaker_returns_none_on_ambiguous_complete_tie() {
        let env = test_env();
        let inv = InstalledSoftwareInventory::from_entries(
            vec![
                make_uninstall(
                    "AlphaSuite",
                    UninstallSource::Hklm64,
                    Some("Alpha Suite"),
                    Some("VendorA"),
                    Some(r"C:\Program Files\VendorA\Nova"),
                ),
                make_uninstall(
                    "BetaSuite",
                    UninstallSource::Hklm64,
                    Some("Beta Suite"),
                    Some("VendorB"),
                    Some(r"C:\Program Files\VendorB\Nova"),
                ),
            ],
            vec![],
        );
        let index = SoftwareAttributionIndex::build(&inv);

        // Both distinct apps share install_dir leaf "Nova" with equal rank -> fail closed (`None`)
        assert!(index
            .match_directory_path(r"C:\Users\Alice\AppData\Roaming\Nova", &env)
            .is_none());
        // But Vendor\App disambiguates cleanly!
        let disambiguated = index
            .match_directory_path(r"C:\Users\Alice\AppData\Roaming\VendorA\Nova", &env)
            .expect("VendorA\\Nova should disambiguate");
        assert_eq!(disambiguated.display_name, "Alpha Suite");
    }

    #[test]
    fn attribute_tree_strictly_respects_six_level_priority_and_blacklist() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);

        let yaml = r#"
rules:
  - id: test-obsidian-cache
    name: Obsidian 缓存
    category: office
    risk_level: safe
    match:
      paths:
        - "%APPDATA%\\Obsidian\\Cache"
    explain:
      summary: "test"
      impact: "test"
    actions:
      - type: quarantine
        label: "清理"
"#;
        let rule_set = RuleSet::from_loaded(
            crate::loader::parse_rules_yaml(yaml, crate::schema::RuleSource::Builtin, None)
                .unwrap(),
        )
        .unwrap();
        let engine = CompiledRuleEngine::compile(rule_set, env.clone()).unwrap();

        let inv = InstalledSoftwareInventory::from_entries(
            vec![make_uninstall(
                "Obsidian",
                UninstallSource::Hkcu,
                Some("Obsidian"),
                Some("Dynalist Inc."),
                Some(r"C:\Users\Alice\AppData\Local\Programs\Obsidian"),
            )],
            vec![AppxPackageEntry {
                package_full_name: "CanonicalGroupLimited.Ubuntu_2204.3.63.0_x64__79rhkp1fndgsc"
                    .to_string(),
                package_name: "CanonicalGroupLimited.Ubuntu".to_string(),
                package_family_name: "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc".to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("Ubuntu".to_string()),
                install_location: None,
            }],
        );

        let mut b = SyntheticTreeBuilder::new();
        let users_f = b.add_dir(FRN_ROOT_DIR, "Users");
        let alice_f = b.add_dir(users_f, "Alice");
        let appdata_f = b.add_dir(alice_f, "AppData");
        let roaming_f = b.add_dir(appdata_f, "Roaming");
        let obsidian_roaming_f = b.add_dir(roaming_f, "Obsidian");
        let obsidian_cache_f = b.add_dir(obsidian_roaming_f, "Cache");
        b.add_file(obsidian_cache_f, "data.bin", 10_000);

        let local_f = b.add_dir(appdata_f, "Local");
        let programs_f = b.add_dir(local_f, "Programs");
        let obsidian_prog_f = b.add_dir(programs_f, "Obsidian");
        let obsidian_sub_f = b.add_dir(obsidian_prog_f, "resources");
        b.add_file(obsidian_sub_f, "app.asar", 50_000);

        let packages_f = b.add_dir(local_f, "Packages");
        let ubuntu_pkg_f = b.add_dir(packages_f, "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc");
        b.add_file(ubuntu_pkg_f, "ext4.vhdx", 100_000);

        let windows_f = b.add_dir(FRN_ROOT_DIR, "Windows");
        let win_obsidian_f = b.add_dir(windows_f, "Obsidian");
        b.add_file(win_obsidian_f, "x.dat", 1024);

        let onedrive_f = b.add_dir(alice_f, "OneDrive");
        let od_obsidian_f = b.add_dir(onedrive_f, "Obsidian");
        b.add_file(od_obsidian_f, "note.md", 1024);

        let tree = b.build();

        let users = tree.find_by_path(r"C:\Users").unwrap();
        let alice = tree.find_by_path(r"C:\Users\Alice").unwrap();
        let appdata = tree.find_by_path(r"C:\Users\Alice\AppData").unwrap();
        let roaming = tree
            .find_by_path(r"C:\Users\Alice\AppData\Roaming")
            .unwrap();
        let obsidian_roaming = tree
            .find_by_path(r"C:\Users\Alice\AppData\Roaming\Obsidian")
            .unwrap();
        let obsidian_cache = tree
            .find_by_path(r"C:\Users\Alice\AppData\Roaming\Obsidian\Cache")
            .unwrap();
        let local = tree.find_by_path(r"C:\Users\Alice\AppData\Local").unwrap();
        let obsidian_prog = tree
            .find_by_path(r"C:\Users\Alice\AppData\Local\Programs\Obsidian")
            .unwrap();
        let obsidian_sub = tree
            .find_by_path(r"C:\Users\Alice\AppData\Local\Programs\Obsidian\resources")
            .unwrap();
        let packages = tree
            .find_by_path(r"C:\Users\Alice\AppData\Local\Packages")
            .unwrap();
        let ubuntu_pkg = tree
            .find_by_path(
                r"C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc",
            )
            .unwrap();
        let windows = tree.find_by_path(r"C:\Windows").unwrap();
        let win_obsidian = tree.find_by_path(r"C:\Windows\Obsidian").unwrap();
        let onedrive = tree.find_by_path(r"C:\Users\Alice\OneDrive").unwrap();
        let od_obsidian = tree
            .find_by_path(r"C:\Users\Alice\OneDrive\Obsidian")
            .unwrap();

        let cls = engine.classify_tree_with_inventory(&tree, &inv, &OrphanConfig::default());
        let index = SoftwareAttributionIndex::build(&inv);
        let attrs = index.attribute_tree(&tree, &env, &blacklist, Some(&cls));

        // Level 1 YAML hit (`Obsidian\Cache`) must NOT be overwritten by Level 6 attribution
        assert!(!attrs.contains_key(&obsidian_cache));
        // Level 4 Structural containers must NOT be attributed
        assert!(!attrs.contains_key(&users));
        assert!(!attrs.contains_key(&alice));
        assert!(!attrs.contains_key(&appdata));
        assert!(!attrs.contains_key(&roaming));
        assert!(!attrs.contains_key(&local));
        assert!(!attrs.contains_key(&packages));
        // Level 5 Protected subtrees (`C:\Windows`, `OneDrive`) must NOT be attributed
        assert!(!attrs.contains_key(&windows));
        assert!(!attrs.contains_key(&win_obsidian));
        assert!(!attrs.contains_key(&onedrive));
        assert!(!attrs.contains_key(&od_obsidian));

        // Level 6 hits:
        // - `AppData\Roaming\Obsidian` -> StrongName
        assert_eq!(
            attrs.get(&obsidian_roaming).map(|a| a.confidence),
            Some(AttributionConfidence::StrongName)
        );
        // - `AppData\Local\Programs\Obsidian` -> ExactPath (and internal subdir `resources` pruned)
        assert_eq!(
            attrs.get(&obsidian_prog).map(|a| a.confidence),
            Some(AttributionConfidence::ExactPath)
        );
        assert!(!attrs.contains_key(&obsidian_sub));
        // - `AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_...` -> ExactPath Appx
        assert_eq!(
            attrs
                .get(&ubuntu_pkg)
                .map(|a| (a.confidence, a.source_kind)),
            Some((AttributionConfidence::ExactPath, SoftwareInstallKind::Appx))
        );
    }

    #[test]
    fn parse_display_icon_spec_handles_quotes_signed_indices_commas_and_rejects_unc() {
        assert_eq!(
            parse_display_icon_spec(r#""c:\Program Files\Cursor\Cursor.exe",0"#),
            Some((r"C:\Program Files\Cursor\Cursor.exe".to_string(), 0))
        );
        assert_eq!(
            parse_display_icon_spec(r#""C:\Program Files\App\icons.dll", -104"#),
            Some((r"C:\Program Files\App\icons.dll".to_string(), -104))
        );
        assert_eq!(
            parse_display_icon_spec(r"d:/Tools/Foo, Bar/app.exe, 3"),
            Some((r"D:\Tools\Foo, Bar\app.exe".to_string(), 3))
        );
        assert_eq!(
            parse_display_icon_spec(r"C:\Tools\Foo, Bar\app.exe"),
            Some((r"C:\Tools\Foo, Bar\app.exe".to_string(), 0))
        );
        assert_eq!(
            parse_display_icon_spec(r"\\fileserver\share\app.exe,0"),
            None
        );
        assert_eq!(parse_display_icon_spec(r"//nas/share/app.exe"), None);
        assert_eq!(
            parse_display_icon_spec(r"@%SystemRoot%\System32\shell32.dll,-1"),
            None
        );
        assert_eq!(parse_display_icon_spec(r"C:\Program Files\App\"), None);
        assert_eq!(parse_display_icon_spec(r"relative\app.exe,0"), None);
    }

    #[test]
    fn attribution_index_persists_display_icon_path_and_signed_index_across_merge() {
        let mut primary = make_uninstall(
            "Cursor",
            UninstallSource::Hkcu,
            Some("Cursor"),
            Some("Anysphere"),
            Some(r"C:\Users\Alice\AppData\Local\Programs\cursor"),
        );
        primary.display_icon = None;

        let mut secondary = make_uninstall(
            "{GUID-CURSOR-ALT}",
            UninstallSource::Hklm32,
            Some("Cursor"),
            Some("Anysphere"),
            Some(r"C:\Users\Alice\AppData\Local\Programs\cursor"),
        );
        secondary.display_icon =
            Some(r#""C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe",-101"#.to_string());

        let inv = InstalledSoftwareInventory::from_entries(vec![primary, secondary], vec![]);
        let idx = SoftwareAttributionIndex::build(&inv);
        let entity = idx.get_entity("win32:cursor").expect("cursor entity");
        assert_eq!(
            entity.display_icon_path.as_deref(),
            Some(r"C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe")
        );
        assert_eq!(entity.display_icon_index, -101);
    }
}
