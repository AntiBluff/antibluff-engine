mod metadata;
mod tarball;
mod version;

#[cfg(test)]
mod tests;

use crate::{send_with_retry, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) use metadata::npm_registry_metadata;
pub(crate) use tarball::download_and_extract_npm_tarball;

pub async fn fetch_npm(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    // Check if target is a direct tarball URL
    if let Some(url) = &target.source_url {
        if url.ends_with(".tgz") || url.ends_with(".tar.gz") {
            return download_and_extract_npm_tarball(
                fetcher,
                target,
                &target.name,
                target.version.as_deref().unwrap_or("unknown"),
                url,
                BTreeMap::new(),
            )
            .await;
        }
    }

    let (pkg_name, version_opt) = version::normalize_npm_target(target);
    let encoded_name = pkg_name.replace('/', "%2F");
    let meta_url = format!("https://registry.npmjs.org/{}", encoded_name);

    tracing::info!("Fetching npm registry metadata from {}", meta_url);
    let resp = send_with_retry(
        fetcher
            .client()
            .get(&meta_url)
            .header("Accept", "application/json"),
    )
    .await
    .with_context(|| format!("Failed to query npm registry for {}", pkg_name))?;

    if !resp.status().is_success() {
        anyhow::bail!(
            "npm registry returned HTTP {} for package '{}'",
            resp.status(),
            pkg_name
        );
    }

    let doc: Value = resp.json().await?;
    let resolved_version = version::resolve_npm_version(&doc, &pkg_name, version_opt.as_deref())?;

    let version_obj = doc
        .get("versions")
        .and_then(|v| v.get(&resolved_version))
        .with_context(|| {
            format!(
                "Version '{}' not found in npm registry for '{}'",
                resolved_version, pkg_name
            )
        })?;

    let tarball_url = version_obj
        .get("dist")
        .and_then(|d| d.get("tarball"))
        .and_then(|t| t.as_str())
        .context("npm version metadata missing dist.tarball")?;

    let metadata = npm_registry_metadata(&doc, &resolved_version, version_opt.as_deref())?;

    download_and_extract_npm_tarball(
        fetcher,
        target,
        &pkg_name,
        &resolved_version,
        tarball_url,
        metadata,
    )
    .await
}
