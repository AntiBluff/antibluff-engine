//! Manifest/METADATA provenance verification against the trusted catalogs.

mod extensions;
mod npm_ide;
mod pypi;
mod urls;

use super::catalogs::{global_catalogs, VerifiedProviderMatch};
use antibluff_core::ExtractedArtifact;
use serde_json::Value;
use std::fs;

pub(crate) use urls::extract_http_urls;
pub(super) use urls::url_belongs_to_provider;

#[cfg(test)]
pub(super) use extensions::verify_browser_extension_manifest;
#[cfg(test)]
pub(super) use npm_ide::{verify_ide_extension_manifest, verify_npm_manifest};
#[cfg(test)]
pub(super) use pypi::verify_pypi_metadata;

/// Verify whether an extracted artifact originates from a trusted provider / canonical popular package
/// across npm, PyPI, Chrome/Firefox Browser Extensions, VS Code IDE Extensions, Homebrew, or AI Skills.
/// Requires multi-attribute provenance proof (matching identity + canonical repository/domain/store ID).
pub fn verify_artifact_provenance(artifact: &ExtractedArtifact) -> Option<VerifiedProviderMatch> {
    let catalogs = global_catalogs();

    // 1. Check npm or VS Code IDE Extension (`package.json`)
    let pkg_manifest = artifact
        .files
        .iter()
        .filter(|f| {
            f.relative_path.ends_with("package.json")
                && !f.relative_path.contains("/node_modules/")
                && !f.relative_path.starts_with("node_modules/")
                && !f.relative_path.contains("/sources/")
                && !f.relative_path.starts_with("sources/")
                && !f.relative_path.contains("/test/")
        })
        .min_by_key(|f| (f.relative_path.matches('/').count(), f.relative_path.len()));
    if let Some(pkg_file) = pkg_manifest {
        if let Ok(raw) = fs::read_to_string(&pkg_file.absolute_path) {
            if let Ok(doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
                let is_vscode_ext = doc.get("engines").and_then(|e| e.get("vscode")).is_some()
                    || pkg_file.relative_path.starts_with("extension/")
                    || artifact
                        .files
                        .iter()
                        .any(|f| f.relative_path == "extension.vsixmanifest");

                if is_vscode_ext {
                    if let Some(m) = npm_ide::verify_ide_extension_manifest(&doc, &catalogs.ide_ext)
                    {
                        return Some(m);
                    }
                } else if let Some(m) = npm_ide::verify_npm_manifest(&doc, &catalogs.npm) {
                    return Some(m);
                }
            }
        }
    }

    // 2. Check PyPI (`METADATA` / `PKG-INFO`)
    if let Some(meta_file) = artifact.files.iter().find(|f| {
        (f.relative_path.ends_with("METADATA") || f.relative_path.ends_with("PKG-INFO"))
            && !f.relative_path.contains("/sources/")
    }) {
        if let Ok(raw) = fs::read_to_string(&meta_file.absolute_path) {
            if let Some(m) = pypi::verify_pypi_metadata(&raw, &catalogs.pypi) {
                return Some(m);
            }
        }
    }

    // 3. Check Chrome / Firefox / Edge Browser Extensions (`manifest.json`)
    if let Some(ext_file) = artifact.files.iter().find(|f| {
        f.relative_path == "manifest.json"
            || (f.relative_path.ends_with("/manifest.json")
                && !f.relative_path.contains("/node_modules/")
                && !f.relative_path.contains("/test/"))
    }) {
        if let Ok(raw) = fs::read_to_string(&ext_file.absolute_path) {
            if let Ok(doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
                if doc.get("manifest_version").is_some() {
                    if let Some(m) = extensions::verify_browser_extension_manifest(
                        &artifact.resolved_name,
                        &doc,
                        &catalogs.browser_ext,
                    ) {
                        return Some(m);
                    }
                }
            }
        }
    }

    // 4. Check Homebrew Formula (`*.rb`) or AI Skills (`SKILL.md`)
    extensions::verify_homebrew_or_skill(artifact, &catalogs.brew_skills)
}
