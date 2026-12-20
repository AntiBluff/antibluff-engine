use crate::{
    discover_dependencies, github, inventory_directory, safe_unpack_zip, sha256_bytes,
    ArtifactFetcher,
};
use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;

/// The Marketplace sometimes serves the VSIX body gzip-compressed regardless of the request's
/// `Accept-Encoding`, so trust the magic bytes: gzip streams are decoded, ZIP bodies pass
/// through, anything else is an error.
pub(super) fn normalize_vsix_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut out = Vec::new();
        GzDecoder::new(bytes)
            .read_to_end(&mut out)
            .context("Failed to decompress gzip-encoded VSIX download")?;
        Ok(out)
    } else if bytes.starts_with(b"PK\x03\x04") {
        Ok(bytes.to_vec())
    } else {
        bail!("unrecognized VSIX payload (neither ZIP nor gzip magic bytes)")
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn unpack_vsix(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    resolved_name: Option<&str>,
    resolved_version: Option<&str>,
    fallback_file_name: &str,
    vsix: Vec<u8>,
    download_urls: Vec<String>,
    metadata: BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    let archive_sha256 = sha256_bytes(&vsix);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("vsix_{}", archive_sha256));
    let complete_marker = extract_dir.join(".antibluff_complete");
    if !complete_marker.exists() || fetcher.config().force_refresh {
        if extract_dir.exists() {
            let _ = fs::remove_dir_all(&extract_dir);
        }
        fs::create_dir_all(&extract_dir)?;
        safe_unpack_zip(&vsix, &extract_dir)?;
        let _ = fs::write(&complete_marker, b"ok");
    }

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        bail!(
            "VS Code extension {} unpacked to zero files",
            resolved_name.unwrap_or(fallback_file_name)
        );
    }
    let dependencies = discover_dependencies(&extract_dir, Ecosystem::VscodeExtension);

    // Registry fetches carry the authoritative unique id; direct URLs are named by their
    // `extension/package.json` (or the file name as a last resort).
    let (inferred_name, inferred_version) =
        crate::infer_package_name_and_version(&files, fallback_file_name, resolved_version);
    let final_name = resolved_name
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or(inferred_name);
    let final_version = resolved_version
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or(inferred_version);

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: final_name,
        resolved_version: final_version,
        download_urls,
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

/// Entry point used by `fetch_previous_version`: `url` is either a direct VSIX URL (marketplace
/// CDN / `vspackage`) or an Open VSX API version URL, resolved through its JSON document.
pub(crate) async fn download_and_extract_vsix_release(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    resolved_name: &str,
    version: &str,
    url: &str,
    mut metadata: BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    let download = if url.contains("open-vsx.org/api") && !url.contains("/file/") {
        let doc: Value = fetcher
            .client()
            .get(url)
            .send()
            .await
            .with_context(|| format!("Open VSX version lookup failed for {}", url))?
            .error_for_status()
            .with_context(|| format!("Open VSX returned an error for {}", url))?
            .json()
            .await
            .context("Open VSX version response was not JSON")?;
        doc.get("files")
            .and_then(|f| f.get("download"))
            .and_then(Value::as_str)
            .with_context(|| format!("Open VSX version {} has no download URL", url))?
            .to_string()
    } else {
        url.to_string()
    };
    let bytes = github::download_bytes(fetcher, &download).await?;
    let vsix = normalize_vsix_bytes(&bytes)?;
    metadata.insert(
        "is_previous_release_of".to_string(),
        Value::String(version.to_string()),
    );
    unpack_vsix(
        fetcher,
        target,
        Some(resolved_name),
        Some(version),
        "extension.vsix",
        vsix,
        vec![download],
        metadata,
    )
}

pub(super) async fn direct_url_fetch(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    url: &str,
) -> Result<ExtractedArtifact> {
    let bytes = github::download_bytes(fetcher, url).await?;
    let vsix = normalize_vsix_bytes(&bytes)
        .with_context(|| format!("Downloaded {} is not a VSIX", url))?;
    let fallback_name = url
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("extension.vsix");
    let metadata = BTreeMap::from([(
        "marketplace_source".to_string(),
        Value::String("direct-url".to_string()),
    )]);
    // Named by the extension's own `package.json` once unpacked.
    unpack_vsix(
        fetcher,
        target,
        None,
        None,
        fallback_name,
        vsix,
        vec![url.to_string()],
        metadata,
    )
}
