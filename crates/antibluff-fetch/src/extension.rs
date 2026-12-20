//! Browser extension fetcher (Chrome Web Store, Firefox AMO, Edge Add-ons, and direct CRX/XPI URLs).

mod crx;
mod source;

pub use crx::strip_crx_header;

use crate::{
    discover_dependencies, inventory_directory, safe_unpack_zip, sha256_bytes, ArtifactFetcher,
};
use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use source::{resolve_download_url, resolve_extension_source};

pub async fn fetch_extension(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let raw = target.source_url.as_deref().unwrap_or(&target.name).trim();

    let ext_source = resolve_extension_source(raw)?;
    let (download_url, ext_identifier) = resolve_download_url(fetcher, &ext_source).await?;

    tracing::info!(
        "Downloading browser extension package from {}",
        download_url
    );
    let bytes = fetcher
        .client()
        .get(&download_url)
        .send()
        .await
        .with_context(|| format!("Failed to download extension from {}", download_url))?
        .error_for_status()?
        .bytes()
        .await?;

    if bytes.is_empty() {
        anyhow::bail!(
            "Extension store returned an empty response (0 bytes) for '{}'",
            ext_identifier
        );
    }

    let archive_sha256 = sha256_bytes(&bytes);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("ext_{}", archive_sha256));

    let mut metadata = BTreeMap::new();
    let (zip_payload, crx_meta) = strip_crx_header(&bytes)?;
    metadata.insert("crx_container".to_string(), crx_meta);

    if !extract_dir.exists() || fetcher.config().force_refresh {
        if extract_dir.exists() {
            let _ = fs::remove_dir_all(&extract_dir);
        }
        fs::create_dir_all(&extract_dir)?;
        safe_unpack_zip(zip_payload, &extract_dir)?;
    }

    let (resolved_name, resolved_version) =
        apply_manifest_metadata(&extract_dir, &ext_identifier, &mut metadata);

    let files = inventory_directory(&extract_dir)?;
    let dependencies = discover_dependencies(&extract_dir, Ecosystem::BrowserExtension);

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name,
        resolved_version,
        download_urls: vec![download_url],
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

/// Read `manifest.json` if present to resolve human-readable extension name and version.
fn apply_manifest_metadata(
    extract_dir: &Path,
    ext_identifier: &str,
    metadata: &mut BTreeMap<String, Value>,
) -> (String, String) {
    let mut resolved_name = ext_identifier.to_string();
    let mut resolved_version = "unknown".to_string();
    let manifest_path = extract_dir.join("manifest.json");
    if !manifest_path.exists() {
        return (resolved_name, resolved_version);
    }
    let Ok(manifest_str) = fs::read_to_string(&manifest_path) else {
        return (resolved_name, resolved_version);
    };
    let Ok(manifest_json) = serde_json::from_str::<Value>(&manifest_str) else {
        return (resolved_name, resolved_version);
    };
    if let Some(name) = manifest_json.get("name").and_then(|v| v.as_str()) {
        if !name.starts_with("__MSG_") {
            resolved_name = format!("{} ({})", name, ext_identifier);
        }
    }
    if let Some(ver) = manifest_json.get("version").and_then(|v| v.as_str()) {
        resolved_version = ver.to_string();
    }
    metadata.insert("manifest".to_string(), manifest_json);
    (resolved_name, resolved_version)
}
