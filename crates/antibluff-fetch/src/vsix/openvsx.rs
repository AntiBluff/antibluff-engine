use super::archive::{normalize_vsix_bytes, unpack_vsix};
use crate::{github, sha256_bytes, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::{bail, Context, Result};
use serde_json::{Number, Value};
use std::collections::BTreeMap;

const OPEN_VSX_API: &str = "https://open-vsx.org/api";

pub(super) async fn openvsx_fetch(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    namespace: &str,
    name: &str,
    requested: Option<&str>,
) -> Result<ExtractedArtifact> {
    let base = format!("{}/{}/{}", OPEN_VSX_API, namespace, name);
    let latest: Value = fetcher
        .client()
        .get(&base)
        .send()
        .await
        .with_context(|| format!("Open VSX lookup failed for {}.{}", namespace, name))?
        .error_for_status()
        .with_context(|| format!("Open VSX has no extension {}.{}", namespace, name))?
        .json()
        .await
        .context("Open VSX metadata response was not JSON")?;

    let all_versions: Vec<String> = latest
        .get("allVersions")
        .and_then(Value::as_object)
        .map(|map| {
            map.keys()
                .filter(|k| !matches!(k.as_str(), "latest" | "pre-release"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let version = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            latest
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .with_context(|| format!("Open VSX extension {}.{} has no versions", namespace, name))?;

    let version_doc: Value = fetcher
        .client()
        .get(format!("{}/{}", base, version))
        .send()
        .await
        .with_context(|| {
            format!(
                "Open VSX version lookup failed for {}.{}@{}",
                namespace, name, version
            )
        })?
        .error_for_status()
        .with_context(|| {
            format!(
                "Open VSX has no version {} of {}.{}",
                version, namespace, name
            )
        })?
        .json()
        .await
        .context("Open VSX version response was not JSON")?;

    let files = version_doc.get("files");
    let download = files
        .and_then(|f| f.get("download"))
        .and_then(Value::as_str)
        .context("Open VSX version response has no download URL")?
        .to_string();
    let bytes = github::download_bytes(fetcher, &download).await?;
    if let Some(sha_entry) = files.and_then(|f| f.get("sha256")).and_then(Value::as_str) {
        verify_openvsx_sha256(fetcher, namespace, name, &version, sha_entry, &bytes).await?;
    }
    let vsix = normalize_vsix_bytes(&bytes)
        .with_context(|| format!("Downloaded {} is neither a ZIP nor a gzip stream", download))?;

    let metadata = build_openvsx_metadata(
        namespace,
        &base,
        &version,
        &all_versions,
        &version_doc,
        files,
    );

    let resolved_name = format!("{}.{}", namespace, name);
    unpack_vsix(
        fetcher,
        target,
        Some(&resolved_name),
        Some(&version),
        &format!("{}.{}.vsix", namespace, name),
        vsix,
        vec![download],
        metadata,
    )
}

/// `files.sha256` is either a hex digest or (observed in practice) a URL to a `.sha256`
/// sibling file; resolve both shapes before comparing.
async fn verify_openvsx_sha256(
    fetcher: &ArtifactFetcher,
    namespace: &str,
    name: &str,
    version: &str,
    sha_entry: &str,
    bytes: &[u8],
) -> Result<()> {
    let expected = if sha_entry.starts_with("http://") || sha_entry.starts_with("https://") {
        github::download_bytes(fetcher, sha_entry)
            .await
            .ok()
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .to_ascii_lowercase()
                    .trim()
                    .to_string()
            })
            .unwrap_or_default()
    } else {
        sha_entry.trim().to_ascii_lowercase()
    };
    let actual = sha256_bytes(bytes).to_ascii_lowercase();
    if !expected.is_empty() && expected != actual {
        bail!(
            "Open VSX sha256 mismatch for {}.{}@{}: registry {} != downloaded {}",
            namespace,
            name,
            version,
            expected,
            actual
        );
    }
    Ok(())
}

fn build_openvsx_metadata(
    namespace: &str,
    base: &str,
    version: &str,
    all_versions: &[String],
    version_doc: &Value,
    files: Option<&Value>,
) -> BTreeMap<String, Value> {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "marketplace_source".to_string(),
        Value::String("open-vsx".to_string()),
    );
    metadata.insert(
        "publisher".to_string(),
        Value::String(namespace.to_string()),
    );
    if let Some(display) = version_doc.get("displayName").and_then(Value::as_str) {
        metadata.insert(
            "display_name".to_string(),
            Value::String(display.to_string()),
        );
    }
    if let Some(ts) = version_doc.get("timestamp").and_then(Value::as_str) {
        metadata.insert("published_at".to_string(), Value::String(ts.to_string()));
    }
    metadata.insert(
        "version_count".to_string(),
        Value::Number(Number::from(all_versions.len() as u64)),
    );
    metadata.insert(
        "vsix_signed".to_string(),
        Value::Bool(
            files
                .and_then(|f| f.get("signature"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
        ),
    );
    metadata.insert(
        "openvsx_trusted_publishing".to_string(),
        Value::Bool(
            version_doc
                .get("publishedWithTrustedPublishing")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
    );
    if let Some(login) = version_doc
        .get("publishedBy")
        .and_then(|p| p.get("login"))
        .and_then(Value::as_str)
    {
        metadata.insert(
            "openvsx_published_by".to_string(),
            Value::String(login.to_string()),
        );
    }
    if let Some(tp) = version_doc.get("targetPlatform").and_then(Value::as_str) {
        metadata.insert("target_platform".to_string(), Value::String(tp.to_string()));
    }
    // Open VSX exposes no per-version publish dates without an extra request per version, so
    // release ordering (not timestamps) picks the predecessor.
    let candidates = all_versions.iter().map(|v| (v.as_str(), None));
    if let Some(prev) = crate::previous_release(version, None, candidates) {
        metadata.insert(
            "previous_version".to_string(),
            Value::String(prev.to_string()),
        );
        // Resolve lazily: the earlier-release downloader understands Open VSX API URLs.
        metadata.insert(
            "previous_download_url".to_string(),
            Value::String(format!("{}/{}", base, prev)),
        );
    }
    metadata
}
