//! Figma Community plugins.
//!
//! `https://www.figma.com/api/plugins/{id}/versions` is served without authentication and
//! returns the plugin's publishing metadata plus the full `manifest.json` of every version
//! (`main`, `ui`, `networkAccess`, `permissions`, `editorType`, ...). The code bundle itself
//! (`code_path`) is only downloadable by a signed-in Figma account, so a registry fetch is
//! manifest-only: the static manifest rules run, and `metadata.code_available` is `false`.
//! Full code analysis is available by scanning a local plugin folder (`manifest.json` +
//! `code.js` / `ui.html`), which `TargetSpec::parse` recognises by manifest shape.

mod metadata;

use crate::{inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{figma_plugin_id_from, ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::Value;
use std::fs;

use metadata::{build_artifact_metadata, build_metadata_doc, build_version_timeline};

pub async fn fetch_figma(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let raw = target.source_url.as_deref().unwrap_or(&target.name);
    let plugin_id = figma_plugin_id_from(raw).with_context(|| {
        format!(
            "'{}' is not a Figma plugin id or Community URL. Use `figma:<numeric-id>`, a figma.com/community/plugin/<id> URL, or scan a local plugin folder containing manifest.json and code.js.",
            raw
        )
    })?;

    let api_url = format!("https://www.figma.com/api/plugins/{}/versions", plugin_id);
    tracing::info!("Fetching Figma Community plugin metadata from {}", api_url);
    let resp = fetcher
        .client()
        .get(&api_url)
        .header("Accept", "application/json")
        .send()
        .await
        .with_context(|| format!("Failed to query Figma Community API for {}", plugin_id))?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "Figma Community API returned HTTP {} for plugin '{}'. If the plugin is private or unpublished, scan the local plugin folder instead.",
            resp.status(),
            plugin_id
        );
    }
    let doc: Value = resp.json().await?;
    if doc.get("error").and_then(|e| e.as_bool()).unwrap_or(false) {
        anyhow::bail!(
            "Figma Community API reported an error for plugin '{}': {}",
            plugin_id,
            doc.get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown")
        );
    }

    let plugin = doc
        .get("meta")
        .and_then(|m| m.get("plugin"))
        .context("Figma response missing meta.plugin")?;
    let versions = plugin
        .get("versions")
        .and_then(|v| v.as_object())
        .context("Figma response missing meta.plugin.versions")?;

    let current_id = plugin
        .get("current_plugin_version_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| {
            // Highest numeric version id when the current pointer is absent.
            versions
                .keys()
                .filter_map(|k| k.parse::<u64>().ok())
                .max()
                .map(|n| n.to_string())
        })
        .context("Figma response has no current plugin version")?;

    // Honour an explicit `@<version>` matching either the version-id or the human version string.
    let (version_id, version_obj) = match target.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => versions
            .iter()
            .find(|(k, obj)| *k == v || obj.get("version").and_then(|x| x.as_str()) == Some(v))
            .map(|(k, obj)| (k.clone(), obj))
            .with_context(|| format!("Version '{}' not found for Figma plugin {}", v, plugin_id))?,
        _ => {
            let obj = versions
                .get(&current_id)
                .context("current plugin version missing from versions map")?;
            (current_id, obj)
        }
    };

    let manifest = version_obj
        .get("manifest")
        .cloned()
        .context("Figma plugin version has no manifest")?;
    let human_version = version_obj
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or(&version_id)
        .to_string();
    let display_name = version_obj
        .get("name")
        .and_then(|v| v.as_str())
        .or_else(|| manifest.get("name").and_then(|v| v.as_str()))
        .unwrap_or(&plugin_id)
        .to_string();

    let version_timeline = build_version_timeline(versions);
    let metadata_doc = build_metadata_doc(plugin, version_obj, &version_timeline, &api_url);

    let manifest_text = serde_json::to_string_pretty(&manifest)?;
    let meta_text = serde_json::to_string_pretty(&metadata_doc)?;
    let archive_sha256 = sha256_bytes(
        &[
            manifest_text.as_bytes(),
            b"\0",
            plugin_id.as_bytes(),
            b"\0",
            version_id.as_bytes(),
        ]
        .concat(),
    );
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("figma_{}_{}", plugin_id, version_id));
    let marker = extract_dir.join(".antibluff_complete");
    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        fs::write(extract_dir.join("manifest.json"), &manifest_text)?;
        fs::write(extract_dir.join("figma_plugin_metadata.json"), &meta_text)?;
        let _ = fs::write(&marker, b"ok");
    }

    let artifact_metadata = build_artifact_metadata(
        manifest,
        plugin,
        version_obj,
        &plugin_id,
        &version_id,
        versions.len(),
        &version_timeline,
    );
    let files = inventory_directory(&extract_dir)?;

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: format!("{} ({})", display_name, plugin_id),
        resolved_version: human_version,
        download_urls: vec![],
        archive_sha256,
        extract_dir,
        files,
        dependencies: vec![],
        metadata: artifact_metadata,
    })
}
