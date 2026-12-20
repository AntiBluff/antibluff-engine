use crate::{
    discover_dependencies, inventory_directory, safe_unpack_tar_gz, safe_unpack_zip, sha256_bytes,
    ArtifactFetcher,
};
use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

pub(crate) async fn download_and_extract_pypi_dists(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    resolved_name: &str,
    resolved_version: &str,
    download_targets: &[(&str, String)],
    metadata: BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    let combined_key = format!(
        "pypi:{}:{}:{}",
        resolved_name,
        resolved_version,
        download_targets
            .iter()
            .map(|(_, u)| u.as_str())
            .collect::<Vec<_>>()
            .join("|")
    );
    let key_hash = sha256_bytes(combined_key.as_bytes());
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("pypi_{}", key_hash));

    let mut download_urls = Vec::new();
    let mut primary_sha256 = key_hash;

    if !extract_dir.exists() || fetcher.config().force_refresh {
        if extract_dir.exists() {
            let _ = fs::remove_dir_all(&extract_dir);
        }
        fs::create_dir_all(&extract_dir)?;

        for (subdir, url) in download_targets {
            tracing::info!("Downloading PyPI {} artifact from {}", subdir, url);
            let bytes = fetcher
                .client()
                .get(url)
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            primary_sha256 = sha256_bytes(&bytes);
            download_urls.push(url.clone());

            let target_sub = extract_dir.join(subdir);
            fs::create_dir_all(&target_sub)?;
            let lower = url.to_ascii_lowercase();
            if lower.ends_with(".whl")
                || lower.ends_with(".zip")
                || bytes.starts_with(b"PK\x03\x04")
            {
                safe_unpack_zip(&bytes, &target_sub)?;
            } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
                safe_unpack_tar_gz(&bytes, &target_sub)?;
            } else {
                let fname = url.rsplit('/').next().unwrap_or("artifact.bin");
                fs::write(target_sub.join(fname), &bytes)?;
            }
        }
    } else {
        for (_, url) in download_targets {
            download_urls.push(url.clone());
        }
    }

    let marker = extract_dir.join(".antibluff_complete");
    if !marker.exists() {
        let _ = fs::write(&marker, b"ok");
    }
    let dependencies = discover_dependencies(&extract_dir, Ecosystem::PyPi);
    let files = inventory_directory(&extract_dir)?;

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: resolved_name.to_string(),
        resolved_version: resolved_version.to_string(),
        download_urls,
        archive_sha256: primary_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}
