//! Metadata-only registry lookups for on-device scans.
//!
//! [`fetch_registry_metadata`] answers the registry's *document* for a package — the same
//! provenance metadata the full fetchers record (publish times, version history, maintainers,
//! per-release scripts, attestation flags), built by the same code paths in `npm.rs` and
//! `pypi.rs` — without downloading any artifact. Every download URL the full path records is
//! stripped by the caller-facing wrapper on `ArtifactFetcher`, so nothing downstream can
//! fetch a tarball from it: `fetch_previous_version` / `fetch_established_version` find no
//! `*_download_url` metadata and return `Ok(None)`.
//!
//! Homebrew has no equivalent: the formula API publishes no per-version release history, and
//! the brew provenance signal (`homebrew_core_verified`) is a bottle checksum match against
//! the API value — a content verification that only the download path can perform.

use crate::{npm, pypi, ArtifactFetcher};
use antibluff_core::Ecosystem;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::BTreeMap;

/// The artifact download URLs the full fetch path records so the engine can diff the previous
/// and established releases. A metadata-only map must not carry them: nothing downstream may
/// be able to fetch a tarball from it.
pub(crate) const ARTIFACT_DOWNLOAD_URL_KEYS: [&str; 4] = [
    "previous_download_url",
    "previous_integrity",
    "established_download_url",
    "established_integrity",
];

/// Drop every artifact download URL from a registry metadata map, in place. With them gone,
/// `fetch_previous_version` / `fetch_established_version` find no `*_download_url` metadata
/// and return `Ok(None)`: the metadata-only path influences provenance *signals* only.
pub(crate) fn strip_artifact_download_urls(metadata: &mut BTreeMap<String, Value>) {
    for key in ARTIFACT_DOWNLOAD_URL_KEYS {
        metadata.remove(key);
    }
}

/// Fetch the registry metadata document for `name@version` — provenance facts only, never an
/// artifact. `Err` means "no metadata available" (unknown package, offline, unsupported
/// ecosystem); callers treat that as a pure on-device scan.
pub(crate) async fn fetch_registry_metadata(
    fetcher: &ArtifactFetcher,
    ecosystem: Ecosystem,
    name: &str,
    version: &str,
) -> Result<BTreeMap<String, Value>> {
    match ecosystem {
        Ecosystem::Npm | Ecosystem::InsomniaPlugin => {
            fetch_npm_metadata(fetcher, name, version).await
        }
        Ecosystem::PyPi => fetch_pypi_metadata(fetcher, name, version).await,
        other => anyhow::bail!(
            "no registry metadata source for ecosystem '{}'",
            other.to_string().to_lowercase()
        ),
    }
}

async fn fetch_npm_metadata(
    fetcher: &ArtifactFetcher,
    name: &str,
    version: &str,
) -> Result<BTreeMap<String, Value>> {
    let encoded_name = name.replace('/', "%2F");
    let meta_url = format!("https://registry.npmjs.org/{encoded_name}");
    let resp = crate::send_with_retry(
        fetcher
            .client()
            .get(&meta_url)
            .header("Accept", "application/json"),
    )
    .await
    .map_err(|e| anyhow!("npm registry metadata request failed: {e}"))?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "npm registry returned HTTP {} for package '{}'",
            resp.status(),
            name
        );
    }
    let doc: Value = resp.json().await?;
    let mut meta = npm::npm_registry_metadata(&doc, version, None)?;
    meta.insert("registry_verified_live".to_string(), Value::Bool(true));
    Ok(meta)
}

async fn fetch_pypi_metadata(
    fetcher: &ArtifactFetcher,
    name: &str,
    version: &str,
) -> Result<BTreeMap<String, Value>> {
    let normalized_name = name.trim().replace(' ', "-");
    let project_url = format!("https://pypi.org/pypi/{}/json", normalized_name);
    let resp = crate::send_with_retry(
        fetcher
            .client()
            .get(&project_url)
            .header("Accept", "application/json"),
    )
    .await
    .map_err(|e| anyhow!("PyPI metadata request failed: {e}"))?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "PyPI returned HTTP {} for package '{}'",
            resp.status(),
            name
        );
    }
    // The project document carries `info` and the full `releases` map; the scanned
    // release's own files sit under `releases[version]` in the same shape the
    // per-version endpoint's `urls` array uses.
    let doc: Value = resp.json().await?;
    let urls: Vec<Value> = doc
        .get("releases")
        .and_then(|r| r.get(version))
        .and_then(|files| files.as_array())
        .cloned()
        .ok_or_else(|| anyhow!("PyPI has no release '{version}' for '{name}'"))?;
    if urls.is_empty() {
        anyhow::bail!("PyPI release '{version}' of '{name}' has no files");
    }
    let any_yanked = urls
        .iter()
        .any(|u| u.get("yanked").and_then(|v| v.as_bool()) == Some(true));
    let release_sha256s: Vec<Value> = urls
        .iter()
        .filter_map(|u| {
            if u.get("yanked").and_then(|v| v.as_bool()) == Some(true) {
                return None;
            }
            u.get("digests")
                .and_then(|d| d.get("sha256"))
                .and_then(|s| s.as_str())
                .map(|s| Value::String(s.to_ascii_lowercase()))
        })
        .collect();
    let mut meta = pypi::pypi_registry_metadata(fetcher, name, &doc, urls, version).await;
    if !any_yanked {
        meta.insert("registry_verified_live".to_string(), Value::Bool(true));
        if !release_sha256s.is_empty() {
            meta.insert(
                "registry_release_sha256s".to_string(),
                Value::Array(release_sha256s),
            );
        }
    }
    Ok(meta)
}

#[cfg(test)]
mod tests;
