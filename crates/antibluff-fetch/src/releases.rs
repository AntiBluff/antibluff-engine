use crate::{npm, obsidian, pypi, vsix, ArtifactFetcher};
use antibluff_core::{Ecosystem, ExtractedArtifact};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;

/// Fetch the earlier release recorded under `<which>_version` / `<which>_download_url`.
pub(crate) async fn fetch_earlier_release(
    fetcher: &ArtifactFetcher,
    artifact: &ExtractedArtifact,
    which: &str,
) -> Result<Option<ExtractedArtifact>> {
    if !fetcher.config().fetch_previous_version {
        return Ok(None);
    }
    let (Some(prev_version), Some(prev_url)) = (
        artifact
            .metadata
            .get(&format!("{which}_version"))
            .and_then(|v| v.as_str()),
        artifact
            .metadata
            .get(&format!("{which}_download_url"))
            .and_then(|v| v.as_str()),
    ) else {
        return Ok(None);
    };

    let mut prev_target = artifact.target.clone();
    prev_target.version = Some(prev_version.to_string());
    prev_target.source_url = None;
    prev_target.local_path = None;

    let mut prev_meta = BTreeMap::new();
    prev_meta.insert(
        "is_previous_release_of".to_string(),
        Value::String(artifact.resolved_version.clone()),
    );
    if let Some(integrity) = artifact.metadata.get(&format!("{which}_integrity")) {
        prev_meta.insert("integrity".to_string(), integrity.clone());
    }

    tracing::info!(
        "Fetching {} release {}@{} for provenance diff",
        which,
        artifact.resolved_name,
        prev_version
    );

    let prev = match artifact.target.ecosystem {
        Ecosystem::Npm | Ecosystem::InsomniaPlugin => {
            npm::download_and_extract_npm_tarball(
                fetcher,
                &prev_target,
                &artifact.resolved_name,
                prev_version,
                prev_url,
                prev_meta,
            )
            .await?
        }
        Ecosystem::PyPi => {
            let subdir = if prev_url.to_ascii_lowercase().ends_with(".whl") {
                "wheel"
            } else {
                "sdist"
            };
            pypi::download_and_extract_pypi_dists(
                fetcher,
                &prev_target,
                &artifact.resolved_name,
                prev_version,
                &[(subdir, prev_url.to_string())],
                prev_meta,
            )
            .await?
        }
        Ecosystem::ObsidianPlugin => {
            obsidian::download_and_extract_obsidian_release(
                fetcher,
                &prev_target,
                &artifact.resolved_name,
                prev_version,
                prev_url,
                prev_meta,
            )
            .await?
        }
        Ecosystem::VscodeExtension => {
            vsix::download_and_extract_vsix_release(
                fetcher,
                &prev_target,
                &artifact.resolved_name,
                prev_version,
                prev_url,
                prev_meta,
            )
            .await?
        }
        _ => return Ok(None),
    };

    Ok(Some(prev))
}
