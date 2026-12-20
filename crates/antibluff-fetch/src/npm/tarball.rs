use crate::{
    discover_dependencies, inventory_directory, safe_unpack_tar_gz, send_with_retry, sha256_bytes,
    ArtifactFetcher,
};
use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub(crate) async fn download_and_extract_npm_tarball(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    pkg_name: &str,
    resolved_version: &str,
    tarball_url: &str,
    metadata: BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    if !fetcher.config().force_refresh {
        if let Some(integrity) = metadata.get("integrity").and_then(Value::as_str) {
            if let Some(extract_dir) =
                crate::find_npm_extract_by_integrity(&fetcher.config().cache_dir, integrity)
            {
                let sha256 = extract_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix("npm_"))
                    .unwrap_or_default();
                match assemble_npm_artifact(
                    fetcher,
                    target,
                    pkg_name,
                    resolved_version,
                    tarball_url,
                    sha256,
                    &extract_dir,
                    &metadata,
                ) {
                    Ok(artifact) => {
                        tracing::info!(
                            "Reusing extracted npm tarball for {}@{} (integrity index)",
                            pkg_name,
                            resolved_version
                        );
                        return Ok(artifact);
                    }
                    Err(e) => {
                        tracing::warn!(
                            "npm integrity index for {}@{} was not usable ({:#}); downloading",
                            pkg_name,
                            resolved_version,
                            e
                        );
                    }
                }
            }
        }
    }

    tracing::info!("Downloading npm tarball {}", tarball_url);
    let bytes = send_with_retry(fetcher.client().get(tarball_url))
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let sha256 = sha256_bytes(&bytes);
    let extract_dir = fetcher.config().cache_dir.join(format!("npm_{}", sha256));
    let complete_marker = extract_dir.join(".antibluff_complete");

    if !complete_marker.exists() || fetcher.config().force_refresh {
        stage_and_commit_tarball(
            &fetcher.config().cache_dir,
            &extract_dir,
            &complete_marker,
            &sha256,
            &bytes,
            fetcher.config().force_refresh,
        )?;
    }

    match assemble_npm_artifact(
        fetcher,
        target,
        pkg_name,
        resolved_version,
        tarball_url,
        &sha256,
        &extract_dir,
        &metadata,
    ) {
        Ok(artifact) => Ok(artifact),
        Err(_) if bytes.len() > 64 => {
            // The cached directory was emptied or never populated: re-extract once in place.
            tracing::warn!(
                "npm extraction for {}@{} yielded no files; re-extracting",
                pkg_name,
                resolved_version
            );
            fs::create_dir_all(&extract_dir)?;
            safe_unpack_tar_gz(&bytes, &extract_dir)?;
            let _ = fs::write(&complete_marker, b"ok");
            assemble_npm_artifact(
                fetcher,
                target,
                pkg_name,
                resolved_version,
                tarball_url,
                &sha256,
                &extract_dir,
                &metadata,
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "npm tarball for {}@{} ({} bytes) unpacked to zero files; refusing to score an empty extraction",
                    pkg_name,
                    resolved_version,
                    bytes.len()
                )
            })
        }
        Err(e) => Err(e),
    }
}

fn stage_and_commit_tarball(
    cache_dir: &Path,
    extract_dir: &Path,
    complete_marker: &Path,
    sha256: &str,
    bytes: &[u8],
    force_refresh: bool,
) -> Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_dir = cache_dir.join(format!(
        ".tmp_npm_{}_{}_{}",
        sha256,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir)?;
    safe_unpack_tar_gz(bytes, &staging_dir)?;
    let _ = fs::write(staging_dir.join(".antibluff_complete"), b"ok");
    // Another worker may have finished extracting the same tarball while we were staging.
    // Never delete a completed extraction out from under a concurrent reader (that race
    // produced "zero deliverable files" verdicts); only replace an incomplete or
    // force-refreshed one.
    let other_completed = complete_marker.exists() && !force_refresh;
    if other_completed {
        let _ = fs::remove_dir_all(&staging_dir);
        return Ok(());
    }
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(extract_dir);
    }
    if fs::rename(&staging_dir, extract_dir).is_err() {
        let _ = fs::remove_dir_all(&staging_dir);
        if !complete_marker.exists() {
            fs::create_dir_all(extract_dir)?;
            safe_unpack_tar_gz(bytes, extract_dir)?;
            let _ = fs::write(complete_marker, b"ok");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn assemble_npm_artifact(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    pkg_name: &str,
    resolved_version: &str,
    tarball_url: &str,
    archive_sha256: &str,
    extract_dir: &Path,
    metadata: &BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    let files = inventory_directory(extract_dir)?;
    if files.is_empty() {
        anyhow::bail!(
            "npm tarball for {}@{} unpacked to zero files",
            pkg_name,
            resolved_version
        );
    }
    if let Some(integrity) = metadata.get("integrity").and_then(Value::as_str) {
        let _ = crate::remember_npm_extract(&fetcher.config().cache_dir, integrity, archive_sha256);
    }
    let dependencies = discover_dependencies(extract_dir, Ecosystem::Npm);
    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: pkg_name.to_string(),
        resolved_version: resolved_version.to_string(),
        download_urls: vec![tarball_url.to_string()],
        archive_sha256: archive_sha256.to_string(),
        extract_dir: extract_dir.to_path_buf(),
        files,
        dependencies,
        metadata: metadata.clone(),
    })
}
