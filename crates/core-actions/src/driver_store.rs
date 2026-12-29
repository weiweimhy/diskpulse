use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::command::{
    validate_oem_inf_name, ProcessInvocation, ProcessRunner, WindowsProcessRunner,
    MAX_PNPUTIL_BATCH_SIZE,
};

const PNPUTIL_ENUM_TIMEOUT: Duration = Duration::from_secs(15);

/// Metadata for a single third-party driver package (`oemN.inf`) in Windows DriverStore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverPackageInfo {
    /// Canonical lowercase `oemN.inf` published name (validated via `validate_oem_inf_name`).
    pub published_name: String,
    /// Original vendor INF filename, e.g. `nvhda.inf`.
    pub original_name: String,
    /// Driver provider name, e.g. `NVIDIA Corporation`.
    pub provider_name: String,
    /// Device setup class name, e.g. `Display`, `MEDIA`, `Extension`.
    pub class_name: String,
    /// Normalized lowercase class GUID, e.g. `{4d36e96c-e325-11ce-bfc1-08002be10318}`.
    pub class_guid: String,
    /// Optional Extension ID when `class_name` is `Extension`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<String>,
    /// Driver release date token if present, e.g. `07/22/2026`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_date: Option<String>,
    /// Driver version string, e.g. `1.4.5.7`.
    pub driver_version: String,
    /// Whether any device (connected or disconnected) currently binds this driver package.
    pub in_use: bool,
    /// Bound device descriptions reported by `pnputil`.
    #[serde(default)]
    pub bound_devices: Vec<String>,
    /// `true` when `!in_use` AND a newer or active package exists for the same driver identity.
    pub is_superseded: bool,
    /// Published name of the active/newer replacement package when `is_superseded == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer_published_name: Option<String>,
    /// Version display of the active/newer replacement package when `is_superseded == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer_driver_version: Option<String>,
    /// Measured total size in bytes of this driver package folder inside
    /// `DriverStore\FileRepository`, when uniquely resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

/// Read-only DriverStore scan summary produced without UAC elevation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverStoreDiscoveryReport {
    /// Total third-party `oemN.inf` packages found in DriverStore.
    pub total_third_party_count: usize,
    /// Count of packages safely classified as superseded old versions (`!in_use` + newer/active exists).
    pub superseded_count: usize,
    /// Count of packages not bound to any device (`!in_use`, including superseded ones).
    pub unused_count: usize,
    /// Sum of measured `size_bytes` across superseded candidates (`is_superseded == true`).
    #[serde(default)]
    pub superseded_total_bytes: u64,
    /// Sum of measured `size_bytes` across all unused candidates (`!in_use`).
    #[serde(default)]
    pub unused_total_bytes: u64,
    /// Candidate removable packages (`!in_use`), ordered with `is_superseded` first.
    pub candidates: Vec<DriverPackageInfo>,
    /// Safe default selection: superseded old `oemN.inf` names capped at `MAX_PNPUTIL_BATCH_SIZE`.
    pub recommended_oem_infs: Vec<String>,
    /// Non-fatal diagnostics (e.g. fallback parser used, or pnputil unavailable).
    #[serde(default)]
    pub warnings: Vec<String>,
}

struct BoundedWindowsRunner(Duration);

impl ProcessRunner for BoundedWindowsRunner {
    fn run(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
    ) -> Result<crate::command::ProcessOutput, crate::error::ActionError> {
        WindowsProcessRunner.run_with_timeout(template_id, invocation, self.0)
    }
}

/// Discovers removable third-party `oemN.inf` driver packages on the local Windows machine using
/// normal-privilege `pnputil.exe` (never triggers UAC and never modifies DriverStore).
pub fn discover_old_driver_packages() -> DriverStoreDiscoveryReport {
    let system_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let pnputil_exe = system_root
        .join("System32")
        .join("pnputil.exe")
        .to_string_lossy()
        .into_owned();
    let runner = BoundedWindowsRunner(PNPUTIL_ENUM_TIMEOUT);
    let mut report = discover_old_driver_packages_with(&runner, &pnputil_exe);
    populate_candidate_sizes_from_system_root(&mut report, &system_root);
    report
}

/// Testable DriverStore discovery entrypoint parameterized by [`ProcessRunner`].
pub fn discover_old_driver_packages_with<P: ProcessRunner>(
    runner: &P,
    pnputil_exe: &str,
) -> DriverStoreDiscoveryReport {
    let mut warnings = Vec::new();

    // Primary path (Windows 11 / modern Windows 10): locale-independent XML with device bindings.
    let xml_inv = ProcessInvocation {
        program: pnputil_exe.to_string(),
        args: vec![
            "/enum-drivers".to_string(),
            "/devices".to_string(),
            "/format".to_string(),
            "xml".to_string(),
        ],
        step_label: "Enumerate third-party DriverStore packages (XML)".to_string(),
        allow_nonzero_exit: true,
    };

    if let Ok(out) = runner.run("pnputil_enum_drivers", &xml_inv) {
        if out.exit_code == 0 && out.stdout.contains("<Driver") {
            let parsed = parse_pnputil_drivers_xml(&out.stdout);
            if !parsed.is_empty() {
                return build_discovery_report(parsed, warnings);
            }
        }
    }

    // Fallback path for older Windows 10 builds lacking `/format xml`:
    // Run `/enum-drivers` + `/enum-devices` and parse with locale-independent pattern extraction.
    let drivers_inv = ProcessInvocation {
        program: pnputil_exe.to_string(),
        args: vec!["/enum-drivers".to_string()],
        step_label: "Enumerate third-party DriverStore packages (text fallback)".to_string(),
        allow_nonzero_exit: true,
    };
    let drivers_out = match runner.run("pnputil_enum_drivers", &drivers_inv) {
        Ok(out) if out.exit_code == 0 => out.stdout,
        Ok(out) => {
            warnings.push(format!(
                "pnputil /enum-drivers 返回非零退出码 ({})，未能自动枚举第三方驱动包。",
                out.exit_code
            ));
            return empty_report(warnings);
        }
        Err(err) => {
            warnings.push(format!("未能调用 pnputil 自动枚举第三方驱动包：{err}"));
            return empty_report(warnings);
        }
    };

    let devices_inv = ProcessInvocation {
        program: pnputil_exe.to_string(),
        args: vec!["/enum-devices".to_string()],
        step_label: "Enumerate PnP devices for active driver cross-check".to_string(),
        allow_nonzero_exit: true,
    };
    let active_infs = match runner.run("pnputil_enum_devices", &devices_inv) {
        Ok(out) if out.exit_code == 0 => extract_oem_infs_from_text(&out.stdout),
        _ => {
            warnings.push(
                "未能通过 pnputil /enum-devices 核对在用设备绑定；为确保安全未自动预选驱动包。"
                    .to_string(),
            );
            return empty_report(warnings);
        }
    };

    let parsed = parse_pnputil_drivers_text(&drivers_out, &active_infs);
    build_discovery_report(parsed, warnings)
}

fn empty_report(warnings: Vec<String>) -> DriverStoreDiscoveryReport {
    DriverStoreDiscoveryReport {
        total_third_party_count: 0,
        superseded_count: 0,
        unused_count: 0,
        superseded_total_bytes: 0,
        unused_total_bytes: 0,
        candidates: Vec::new(),
        recommended_oem_infs: Vec::new(),
        warnings,
    }
}

/// Parses `pnputil /enum-drivers /devices /format xml` output into raw [`DriverPackageInfo`] entries.
pub fn parse_pnputil_drivers_xml(xml: &str) -> Vec<DriverPackageInfo> {
    let mut results = Vec::new();
    let mut cursor = xml;

    while let Some(start_idx) = cursor.find("<Driver ") {
        let rest = &cursor[start_idx..];
        let Some(end_tag_rel) = rest.find("</Driver>") else {
            break;
        };
        let block = &rest[..end_tag_rel + "</Driver>".len()];
        cursor = &rest[end_tag_rel + "</Driver>".len()..];

        let Some(raw_name) = extract_xml_attr(block, "DriverName") else {
            continue;
        };
        let Ok(published_name) = validate_oem_inf_name(&raw_name) else {
            continue;
        };

        let original_name = extract_xml_text(block, "OriginalName").unwrap_or_default();
        let provider_name = extract_xml_text(block, "ProviderName").unwrap_or_default();
        let class_name = extract_xml_text(block, "ClassName").unwrap_or_default();
        let class_guid = extract_xml_text(block, "ClassGuid")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let extension_id = extract_xml_text(block, "ExtensionId")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let raw_version = extract_xml_text(block, "DriverVersion").unwrap_or_default();
        let (driver_date, driver_version) = split_driver_date_version(&raw_version);

        let mut bound_devices = Vec::new();
        let mut has_device_tag = false;
        if let Some(dev_start) = block.find("<Devices>") {
            if let Some(dev_end) = block[dev_start..].find("</Devices>") {
                let dev_section = &block[dev_start..dev_start + dev_end];
                let mut dcur = dev_section;
                while let Some(di) = dcur.find("<Device ") {
                    has_device_tag = true;
                    let drest = &dcur[di..];
                    let Some(de) = drest.find("</Device>") else {
                        break;
                    };
                    let dblock = &drest[..de + "</Device>".len()];
                    dcur = &drest[de + "</Device>".len()..];
                    if let Some(desc) = extract_xml_text(dblock, "DeviceDescription") {
                        if !desc.is_empty() && !bound_devices.contains(&desc) {
                            bound_devices.push(desc);
                        }
                    }
                }
            }
        }

        results.push(DriverPackageInfo {
            published_name,
            original_name,
            provider_name,
            class_name,
            class_guid,
            extension_id,
            driver_date,
            driver_version,
            in_use: has_device_tag || !bound_devices.is_empty(),
            bound_devices,
            is_superseded: false,
            newer_published_name: None,
            newer_driver_version: None,
            size_bytes: None,
        });
    }

    results
}

/// Locale-independent fallback parser for plain-text `pnputil /enum-drivers` combined with the set
/// of `oemN.inf` names referenced by `pnputil /enum-devices`.
pub fn parse_pnputil_drivers_text(
    drivers_stdout: &str,
    active_oem_infs: &BTreeSet<String>,
) -> Vec<DriverPackageInfo> {
    let mut results = Vec::new();
    let mut current_lines: Vec<(&str, &str)> = Vec::new();

    let flush = |lines: &mut Vec<(&str, &str)>, out: &mut Vec<DriverPackageInfo>| {
        if lines.is_empty() {
            return;
        }
        let mut published_name: Option<String> = None;
        let mut original_name = String::new();
        let mut provider_name = String::new();
        let mut class_name = String::new();
        let mut class_guid = String::new();
        let mut extension_id: Option<String> = None;
        let mut driver_date: Option<String> = None;
        let mut driver_version = String::new();

        for (idx, (key, val)) in lines.iter().enumerate() {
            let key_low = key.to_ascii_lowercase();
            let val_trim = val.trim();
            if published_name.is_none() {
                if let Ok(valid_oem) = validate_oem_inf_name(val_trim) {
                    published_name = Some(valid_oem);
                    continue;
                }
            }
            if original_name.is_empty()
                && (key_low.contains("original")
                    || key.contains("原始")
                    || (idx == 1 && val_trim.to_ascii_lowercase().ends_with(".inf")))
            {
                original_name = val_trim.to_string();
                continue;
            }
            if provider_name.is_empty() && (key_low.contains("provider") || key.contains("提供"))
            {
                provider_name = val_trim.to_string();
                continue;
            }
            if class_guid.is_empty()
                && val_trim.starts_with('{')
                && val_trim.ends_with('}')
                && val_trim.len() == 38
                && !key_low.contains("extension")
                && !key.contains("扩展")
            {
                class_guid = val_trim.to_ascii_lowercase();
                continue;
            }
            if extension_id.is_none()
                && (key_low.contains("extension") || key.contains("扩展"))
                && val_trim.starts_with('{')
            {
                extension_id = Some(val_trim.to_ascii_lowercase());
                continue;
            }
            if class_name.is_empty()
                && ((key_low.contains("class name") || key.contains("类名"))
                    && !val_trim.starts_with('{'))
            {
                class_name = val_trim.to_string();
                continue;
            }
            if driver_version.is_empty()
                && (key_low.contains("driver version")
                    || key.contains("版本")
                    || looks_like_driver_date_version(val_trim))
            {
                let (d, v) = split_driver_date_version(val_trim);
                driver_date = d;
                driver_version = v;
                continue;
            }
        }

        if let Some(pub_name) = published_name {
            let in_use = active_oem_infs.contains(&pub_name);
            out.push(DriverPackageInfo {
                published_name: pub_name,
                original_name,
                provider_name,
                class_name,
                class_guid,
                extension_id,
                driver_date,
                driver_version,
                in_use,
                bound_devices: Vec::new(),
                is_superseded: false,
                newer_published_name: None,
                newer_driver_version: None,
                size_bytes: None,
            });
        }
        lines.clear();
    };

    for raw_line in drivers_stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            flush(&mut current_lines, &mut results);
            continue;
        }
        if let Some((k, v)) = split_key_value_line(trimmed) {
            // Start of a new record even if blank line was omitted.
            if !current_lines.is_empty() && validate_oem_inf_name(v.trim()).is_ok() {
                flush(&mut current_lines, &mut results);
            }
            current_lines.push((k, v));
        }
    }
    flush(&mut current_lines, &mut results);
    results
}

fn split_key_value_line(line: &str) -> Option<(&str, &str)> {
    // Support both ASCII ':' and full-width Chinese '：'.
    if let Some(pos) = line.find(':') {
        return Some((line[..pos].trim(), line[pos + 1..].trim()));
    }
    if let Some(pos) = line.find('：') {
        return Some((line[..pos].trim(), line[pos + '：'.len_utf8()..].trim()));
    }
    None
}

fn extract_oem_infs_from_text(text: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        if let Some((_, val)) = split_key_value_line(line.trim()) {
            if let Ok(valid) = validate_oem_inf_name(val.trim()) {
                set.insert(valid);
            }
        }
    }
    set
}

/// Classifies superseded vs standalone-unused packages and builds the final report.
pub fn build_discovery_report(
    mut packages: Vec<DriverPackageInfo>,
    warnings: Vec<String>,
) -> DriverStoreDiscoveryReport {
    // Deduplicate by `published_name` (defensive against malformed output).
    let mut seen_names = BTreeSet::new();
    packages.retain(|p| seen_names.insert(p.published_name.clone()));

    let total_third_party_count = packages.len();

    // Group by `(original_name, class_guid, extension_id)` to detect older superseded versions.
    type GroupKey = (String, String, String);
    let mut groups: BTreeMap<GroupKey, Vec<usize>> = BTreeMap::new();
    for (idx, pkg) in packages.iter().enumerate() {
        let orig = pkg.original_name.trim().to_ascii_lowercase();
        if orig.is_empty() {
            continue;
        }
        let key = (
            orig,
            pkg.class_guid.trim().to_ascii_lowercase(),
            pkg.extension_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
        );
        groups.entry(key).or_default().push(idx);
    }

    for indices in groups.values() {
        if indices.len() < 2 {
            continue;
        }
        // Pick the active/newest winner in this driver family:
        // prefer `in_use == true` first, then highest `(version_quad, date_ymd, published_name)`.
        let Some(&winner_idx) = indices.iter().max_by(|&&a, &&b| {
            let pa = &packages[a];
            let pb = &packages[b];
            pa.in_use
                .cmp(&pb.in_use)
                .then_with(|| driver_sort_key(pa).cmp(&driver_sort_key(pb)))
                .then_with(|| pa.published_name.cmp(&pb.published_name))
        }) else {
            continue;
        };

        let winner_name = packages[winner_idx].published_name.clone();
        let winner_ver = format_version_display(&packages[winner_idx]);
        let winner_in_use = packages[winner_idx].in_use;
        let winner_key = driver_sort_key(&packages[winner_idx]);

        for &idx in indices {
            if idx == winner_idx || packages[idx].in_use {
                continue;
            }
            let cand_key = driver_sort_key(&packages[idx]);
            // Mark superseded if the winner is actively bound (even same version duplicate)
            // OR strictly newer than this unused package.
            if winner_in_use || cand_key < winner_key {
                packages[idx].is_superseded = true;
                packages[idx].newer_published_name = Some(winner_name.clone());
                packages[idx].newer_driver_version = Some(winner_ver.clone());
            }
        }
    }

    let mut candidates: Vec<DriverPackageInfo> =
        packages.into_iter().filter(|p| !p.in_use).collect();

    candidates.sort_by(|a, b| {
        b.is_superseded
            .cmp(&a.is_superseded)
            .then_with(|| {
                a.provider_name
                    .to_ascii_lowercase()
                    .cmp(&b.provider_name.to_ascii_lowercase())
            })
            .then_with(|| {
                a.original_name
                    .to_ascii_lowercase()
                    .cmp(&b.original_name.to_ascii_lowercase())
            })
            .then_with(|| a.published_name.cmp(&b.published_name))
    });

    let superseded_count = candidates.iter().filter(|c| c.is_superseded).count();
    let unused_count = candidates.len();
    let superseded_total_bytes: u64 = candidates
        .iter()
        .filter(|c| c.is_superseded)
        .filter_map(|c| c.size_bytes)
        .sum();
    let unused_total_bytes: u64 = candidates.iter().filter_map(|c| c.size_bytes).sum();
    let recommended_oem_infs: Vec<String> = candidates
        .iter()
        .filter(|c| c.is_superseded)
        .take(MAX_PNPUTIL_BATCH_SIZE)
        .map(|c| c.published_name.clone())
        .collect();

    DriverStoreDiscoveryReport {
        total_third_party_count,
        superseded_count,
        unused_count,
        superseded_total_bytes,
        unused_total_bytes,
        candidates,
        recommended_oem_infs,
        warnings,
    }
}

/// Populates `size_bytes` for each candidate package by matching its `<original_name>_*` folder
/// under `<system_root>\System32\DriverStore\FileRepository`, disambiguating multi-version
/// folders via `<system_root>\INF\<published_name>`.
pub fn populate_candidate_sizes_from_system_root(
    report: &mut DriverStoreDiscoveryReport,
    system_root: &std::path::Path,
) {
    if report.candidates.is_empty() {
        return;
    }
    let repo_dir = system_root
        .join("System32")
        .join("DriverStore")
        .join("FileRepository");
    let inf_dir = system_root.join("INF");

    let Ok(entries) = std::fs::read_dir(&repo_dir) else {
        return;
    };
    let mut dirs_by_prefix: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_ascii_lowercase()) else {
            continue;
        };
        if let Some(inf_pos) = name.find(".inf_") {
            let prefix = name[..inf_pos + 4].to_string();
            dirs_by_prefix.entry(prefix).or_default().push(path);
        }
    }

    for cand in &mut report.candidates {
        let orig_low = cand.original_name.trim().to_ascii_lowercase();
        if orig_low.is_empty() {
            continue;
        }
        let Some(matches) = dirs_by_prefix.get(&orig_low) else {
            continue;
        };
        let resolved_dir = if matches.len() == 1 {
            Some(&matches[0])
        } else {
            let oem_inf_path = inf_dir.join(&cand.published_name);
            let oem_bytes = std::fs::read(&oem_inf_path).ok();
            oem_bytes.as_deref().and_then(|expected| {
                matches.iter().find(|dir| {
                    std::fs::read(dir.join(&cand.original_name))
                        .map(|actual| actual == expected)
                        .unwrap_or(false)
                })
            })
        };
        if let Some(dir) = resolved_dir {
            cand.size_bytes = Some(measure_dir_logical_bytes(dir));
        }
    }

    report.superseded_total_bytes = report
        .candidates
        .iter()
        .filter(|c| c.is_superseded)
        .filter_map(|c| c.size_bytes)
        .sum();
    report.unused_total_bytes = report.candidates.iter().filter_map(|c| c.size_bytes).sum();
}

fn measure_dir_logical_bytes(root: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

fn format_version_display(pkg: &DriverPackageInfo) -> String {
    match (&pkg.driver_date, pkg.driver_version.as_str()) {
        (Some(d), v) if !v.is_empty() => format!("{v} ({d})"),
        (Some(d), _) => d.clone(),
        (None, v) => v.to_string(),
    }
}

type DriverVersionQuad = (u64, u64, u64, u64);
type DriverDateYmd = (u32, u32, u32);

fn driver_sort_key(pkg: &DriverPackageInfo) -> (DriverVersionQuad, DriverDateYmd) {
    (
        parse_version_quad(&pkg.driver_version),
        pkg.driver_date
            .as_deref()
            .map(parse_mmddyyyy)
            .unwrap_or((0, 0, 0)),
    )
}

fn parse_version_quad(v: &str) -> DriverVersionQuad {
    let mut parts = v
        .trim()
        .split('.')
        .map(|s| s.trim().parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn parse_mmddyyyy(d: &str) -> (u32, u32, u32) {
    let parts: Vec<&str> = d.trim().split('/').collect();
    if parts.len() == 3 {
        let mm = parts[0].parse::<u32>().unwrap_or(0);
        let dd = parts[1].parse::<u32>().unwrap_or(0);
        let yyyy = parts[2].parse::<u32>().unwrap_or(0);
        return (yyyy, mm, dd);
    }
    (0, 0, 0)
}

fn looks_like_driver_date_version(val: &str) -> bool {
    let mut parts = val.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    first.split('/').count() == 3 && second.split('.').count() >= 2
}

fn split_driver_date_version(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, String::new());
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 2 && parts[0].split('/').count() == 3 {
        (Some(parts[0].to_string()), parts[1..].join(" "))
    } else {
        (None, trimmed.to_string())
    }
}

fn extract_xml_attr(block: &str, attr_name: &str) -> Option<String> {
    let needle = format!("{attr_name}=\"");
    let start = block.find(&needle)? + needle.len();
    let rest = &block[start..];
    let end = rest.find('"')?;
    Some(unescape_xml(&rest[..end]))
}

fn extract_xml_text(block: &str, tag_name: &str) -> Option<String> {
    let open = format!("<{tag_name}>");
    let close = format!("</{tag_name}>");
    let start = block.find(&open)? + open.len();
    let rest = &block[start..];
    let end = rest.find(&close)?;
    Some(unescape_xml(rest[..end].trim()))
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{MockProcessRunner, ProcessOutput};

    #[test]
    fn parses_xml_and_classifies_superseded_vs_standalone_unused_drivers() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<PnpUtil Version="10.0.26300" Command="/enum-drivers /devices /format xml">
    <Driver DriverName="oem53.inf">
        <OriginalName>nvhda.inf</OriginalName>
        <ProviderName>NVIDIA Corporation</ProviderName>
        <ClassName>MEDIA</ClassName>
        <ClassGuid>{4d36e96c-e325-11ce-bfc1-08002be10318}</ClassGuid>
        <DriverVersion>07/22/2026 1.4.5.7</DriverVersion>
        <Devices>
            <Device InstanceId="HDAUDIO\FUNC_01">
                <DeviceDescription>NVIDIA High Definition Audio</DeviceDescription>
                <Status>Started</Status>
            </Device>
        </Devices>
    </Driver>
    <Driver DriverName="oem45.inf">
        <OriginalName>nvhda.inf</OriginalName>
        <ProviderName>NVIDIA Corporation</ProviderName>
        <ClassName>MEDIA</ClassName>
        <ClassGuid>{4d36e96c-e325-11ce-bfc1-08002be10318}</ClassGuid>
        <DriverVersion>01/20/2026 1.4.5.7</DriverVersion>
    </Driver>
    <Driver DriverName="oem4.inf">
        <OriginalName>nvhda.inf</OriginalName>
        <ProviderName>NVIDIA Corporation</ProviderName>
        <ClassName>MEDIA</ClassName>
        <ClassGuid>{4d36e96c-e325-11ce-bfc1-08002be10318}</ClassGuid>
        <DriverVersion>06/01/2025 1.4.5.0</DriverVersion>
    </Driver>
    <Driver DriverName="oem37.inf">
        <OriginalName>prnms009.inf</OriginalName>
        <ProviderName>Microsoft &amp; Partners</ProviderName>
        <ClassName>Printer</ClassName>
        <ClassGuid>{4d36e979-e325-11ce-bfc1-08002be10318}</ClassGuid>
        <DriverVersion>06/21/2006 10.0.26100.1882</DriverVersion>
    </Driver>
</PnpUtil>"#;

        let parsed = parse_pnputil_drivers_xml(xml);
        assert_eq!(parsed.len(), 4);
        assert!(parsed[0].in_use);
        assert_eq!(
            parsed[0].bound_devices,
            vec!["NVIDIA High Definition Audio"]
        );
        assert_eq!(parsed[3].provider_name, "Microsoft & Partners");

        let report = build_discovery_report(parsed, Vec::new());
        assert_eq!(report.total_third_party_count, 4);
        assert_eq!(report.superseded_count, 2);
        assert_eq!(report.unused_count, 3);
        assert_eq!(
            report.recommended_oem_infs,
            vec!["oem4.inf".to_string(), "oem45.inf".to_string()]
        );
        // Active oem53.inf is never in candidates!
        assert!(report
            .candidates
            .iter()
            .all(|c| c.published_name != "oem53.inf"));
        // Standalone printer driver is present as opt-in (not superseded).
        let printer = report
            .candidates
            .iter()
            .find(|c| c.published_name == "oem37.inf")
            .unwrap();
        assert!(!printer.is_superseded);
        // Superseded driver references newer oem53.inf.
        let old_nv = report
            .candidates
            .iter()
            .find(|c| c.published_name == "oem45.inf")
            .unwrap();
        assert!(old_nv.is_superseded);
        assert_eq!(old_nv.newer_published_name.as_deref(), Some("oem53.inf"));
    }

    #[test]
    fn fallback_text_parser_handles_localized_chinese_output() {
        let drivers_text = r#"Microsoft PnP 工具

发布名称:     oem26.inf
原始名称:     e2fn.inf
提供程序名称: Intel
类名:         Net
类 GUID:      {4d36e972-e325-11ce-bfc1-08002be10318}
驱动程序版本: 10/03/2023 2.1.4.2

发布名称:     oem12.inf
原始名称:     e2fn.inf
提供程序名称: Intel
类名:         Net
类 GUID:      {4d36e972-e325-11ce-bfc1-08002be10318}
驱动程序版本: 05/30/2022 2.1.1.14
"#;
        let devices_text = r#"实例 ID:    PCI\VEN_8086
驱动程序名称: oem26.inf
"#;
        let runner = MockProcessRunner::new();
        runner.enqueue_response(
            "pnputil.exe",
            Ok(ProcessOutput {
                exit_code: 87, // Simulate older Win10 rejecting `/format xml`
                stdout: String::new(),
                stderr: "invalid option".to_string(),
            }),
        );
        runner.enqueue_response(
            "pnputil.exe",
            Ok(ProcessOutput {
                exit_code: 0,
                stdout: drivers_text.to_string(),
                stderr: String::new(),
            }),
        );
        runner.enqueue_response(
            "pnputil.exe",
            Ok(ProcessOutput {
                exit_code: 0,
                stdout: devices_text.to_string(),
                stderr: String::new(),
            }),
        );

        let report = discover_old_driver_packages_with(&runner, r"C:\Windows\System32\pnputil.exe");
        assert_eq!(report.total_third_party_count, 2);
        assert_eq!(report.superseded_count, 1);
        assert_eq!(report.recommended_oem_infs, vec!["oem12.inf".to_string()]);
    }

    #[test]
    fn populate_candidate_sizes_resolves_unique_and_disambiguated_folders() {
        let base =
            std::env::temp_dir().join(format!("diskpulse_driver_size_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let repo = base
            .join("System32")
            .join("DriverStore")
            .join("FileRepository");
        let inf_dir = base.join("INF");
        std::fs::create_dir_all(&inf_dir).unwrap();

        // Single-match folder: prnms009.inf
        let prn_dir = repo.join("prnms009.inf_amd64_aaaa");
        std::fs::create_dir_all(&prn_dir).unwrap();
        std::fs::write(prn_dir.join("prnms009.inf"), vec![b'p'; 100]).unwrap();
        std::fs::write(prn_dir.join("data.bin"), vec![b'x'; 900]).unwrap();

        // Multi-version folder: nv_dispig.inf (old 5000B vs new 9000B)
        let nv_old = repo.join("nv_dispig.inf_amd64_1111");
        let nv_new = repo.join("nv_dispig.inf_amd64_2222");
        std::fs::create_dir_all(&nv_old).unwrap();
        std::fs::create_dir_all(&nv_new).unwrap();
        std::fs::write(nv_old.join("nv_dispig.inf"), b"NV-OLD-INF").unwrap();
        std::fs::write(nv_old.join("payload.dll"), vec![b'a'; 4990]).unwrap();
        std::fs::write(nv_new.join("nv_dispig.inf"), b"NV-NEW-INF").unwrap();
        std::fs::write(nv_new.join("payload.dll"), vec![b'b'; 8990]).unwrap();
        std::fs::write(inf_dir.join("oem12.inf"), b"NV-OLD-INF").unwrap();

        let mut report = DriverStoreDiscoveryReport {
            total_third_party_count: 3,
            superseded_count: 1,
            unused_count: 2,
            superseded_total_bytes: 0,
            unused_total_bytes: 0,
            candidates: vec![
                DriverPackageInfo {
                    published_name: "oem12.inf".to_string(),
                    original_name: "nv_dispig.inf".to_string(),
                    provider_name: "NVIDIA".to_string(),
                    class_name: "Display".to_string(),
                    class_guid: "{4d36e968-e325-11ce-bfc1-08002be10318}".to_string(),
                    extension_id: None,
                    driver_date: None,
                    driver_version: "31.0".to_string(),
                    in_use: false,
                    bound_devices: vec![],
                    is_superseded: true,
                    newer_published_name: Some("oem60.inf".to_string()),
                    newer_driver_version: None,
                    size_bytes: None,
                },
                DriverPackageInfo {
                    published_name: "oem37.inf".to_string(),
                    original_name: "prnms009.inf".to_string(),
                    provider_name: "Microsoft".to_string(),
                    class_name: "Printer".to_string(),
                    class_guid: "{4d36e979-e325-11ce-bfc1-08002be10318}".to_string(),
                    extension_id: None,
                    driver_date: None,
                    driver_version: "10.0".to_string(),
                    in_use: false,
                    bound_devices: vec![],
                    is_superseded: false,
                    newer_published_name: None,
                    newer_driver_version: None,
                    size_bytes: None,
                },
            ],
            recommended_oem_infs: vec!["oem12.inf".to_string()],
            warnings: vec![],
        };

        populate_candidate_sizes_from_system_root(&mut report, &base);
        assert_eq!(report.candidates[0].size_bytes, Some(5000));
        assert_eq!(report.candidates[1].size_bytes, Some(1000));
        assert_eq!(report.superseded_total_bytes, 5000);
        assert_eq!(report.unused_total_bytes, 6000);

        let _ = std::fs::remove_dir_all(&base);
    }
}
