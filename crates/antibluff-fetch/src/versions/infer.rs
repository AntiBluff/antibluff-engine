//! Package name and version inference from unpacked manifest files.

use antibluff_core::{ArtifactFile, Ecosystem};
use std::fs;

const ARCHIVE_SUFFIXES: [&str; 9] = [
    ".tar.gz",
    ".tgz",
    ".whl",
    ".vsix",
    ".crx",
    ".xpi",
    ".zip",
    ".zsh-theme",
    ".plugin.zsh",
];

/// Infer the canonical package name and version from unpacked manifest files (`package.json`,
/// Python `METADATA`/`PKG-INFO`, or `SKILL.md`), falling back to stripping archive/version suffixes.
pub(crate) fn infer_package_name_and_version(
    files: &[ArtifactFile],
    fallback_file_name: &str,
    explicit_version: Option<&str>,
) -> (String, String) {
    if let Some(found) = infer_from_package_json(files, explicit_version) {
        return found;
    }
    if let Some(found) = infer_from_python_meta(files, explicit_version) {
        return found;
    }
    if let Some(found) = infer_from_plugin_manifest(files, explicit_version) {
        return found;
    }
    (
        strip_archive_suffix(fallback_file_name),
        explicit_version.unwrap_or("local").to_string(),
    )
}

fn infer_from_package_json(
    files: &[ArtifactFile],
    explicit_version: Option<&str>,
) -> Option<(String, String)> {
    // Check root-most `package.json` (excluding `node_modules/`, `vendor/`, and `sources/`)
    let pf = rootmost_matching(files, |rel, fname| {
        fname.eq_ignore_ascii_case("package.json")
            && !rel.contains("/node_modules/")
            && !rel.starts_with("node_modules/")
            && !rel.contains("/vendor/")
            && !rel.starts_with("vendor/")
            && !rel.contains("/sources/")
            && !rel.starts_with("sources/")
    })?;

    let txt = fs::read_to_string(&pf.absolute_path).ok()?;
    let doc = serde_json::from_str::<serde_json::Value>(&txt).ok()?;
    let name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let ver = doc
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    Some((
        name.to_string(),
        ver.or(explicit_version).unwrap_or("local").to_string(),
    ))
}

fn infer_from_python_meta(
    files: &[ArtifactFile],
    explicit_version: Option<&str>,
) -> Option<(String, String)> {
    let mf = rootmost_matching(files, |rel, fname| {
        (fname == "METADATA" || fname == "PKG-INFO")
            && !rel.contains("/sources/")
            && !rel.starts_with("sources/")
    })?;

    let txt = fs::read_to_string(&mf.absolute_path).ok()?;
    let mut found_name: Option<String> = None;
    let mut found_ver: Option<String> = None;
    for line in txt.lines().take(40) {
        if found_name.is_none() {
            if let Some(rest) = line.strip_prefix("Name:") {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    found_name = Some(trimmed.to_string());
                }
            }
        }
        if found_ver.is_none() {
            if let Some(rest) = line.strip_prefix("Version:") {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    found_ver = Some(trimmed.to_string());
                }
            }
        }
        if found_name.is_some() && found_ver.is_some() {
            break;
        }
    }
    let name = found_name?;
    let ver = found_ver
        .or_else(|| explicit_version.map(str::to_string))
        .unwrap_or_else(|| "local".to_string());
    Some((name, ver))
}

fn infer_from_plugin_manifest(
    files: &[ArtifactFile],
    explicit_version: Option<&str>,
) -> Option<(String, String)> {
    // Obsidian / Figma plugin `manifest.json` (root-most; browser-extension manifests are
    // skipped by `plugin_ecosystem_from_manifest_json`)
    let mf = rootmost_matching(files, |rel, fname| {
        fname.eq_ignore_ascii_case("manifest.json")
            && !rel.contains("/node_modules/")
            && !rel.starts_with("node_modules/")
    })?;

    let txt = fs::read_to_string(&mf.absolute_path).ok()?;
    let doc = serde_json::from_str::<serde_json::Value>(&txt).ok()?;
    let eco = antibluff_core::plugin_ecosystem_from_manifest_json(&doc)?;
    let id = doc.get("id").and_then(|v| v.as_str()).map(str::trim);
    let name = doc.get("name").and_then(|v| v.as_str()).map(str::trim);
    let ver = doc.get("version").and_then(|v| v.as_str()).map(str::trim);
    let chosen = match eco {
        Ecosystem::ObsidianPlugin => id.or(name),
        _ => name.or(id),
    };
    let n = chosen.filter(|s| !s.is_empty())?;
    Some((
        n.to_string(),
        ver.or(explicit_version).unwrap_or("local").to_string(),
    ))
}

fn rootmost_matching(
    files: &[ArtifactFile],
    pred: impl Fn(&str, &str) -> bool,
) -> Option<&ArtifactFile> {
    let mut matches: Vec<&ArtifactFile> = files
        .iter()
        .filter(|f| {
            let rel = f.relative_path.as_str();
            let fname = rel.rsplit('/').next().unwrap_or(rel);
            pred(rel, fname)
        })
        .collect();
    matches.sort_by_key(|f| f.relative_path.matches('/').count());
    matches.first().copied()
}

fn strip_archive_suffix(fallback_file_name: &str) -> String {
    let lower = fallback_file_name.to_ascii_lowercase();
    for ext in ARCHIVE_SUFFIXES {
        if lower.ends_with(ext) {
            return fallback_file_name[..fallback_file_name.len() - ext.len()].to_string();
        }
    }
    fallback_file_name.to_string()
}
