mod dist;
mod metadata;
mod spec;

use crate::ArtifactFetcher;
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::Value;

pub(crate) use dist::download_and_extract_pypi_dists;
pub(crate) use metadata::pypi_registry_metadata;

pub async fn fetch_pypi(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let (pkg_name, version_opt) = spec::normalize_pypi_target(target);
    let api_url = match &version_opt {
        Some(ver) => format!("https://pypi.org/pypi/{}/{}/json", pkg_name, ver),
        None => format!("https://pypi.org/pypi/{}/json", pkg_name),
    };

    tracing::info!("Fetching PyPI metadata from {}", api_url);
    let resp = fetcher
        .client()
        .get(&api_url)
        .header("Accept", "application/json")
        .send()
        .await
        .with_context(|| format!("Failed to query PyPI JSON API for {}", pkg_name))?;

    if !resp.status().is_success() {
        anyhow::bail!(
            "PyPI returned HTTP {} for package '{}'",
            resp.status(),
            pkg_name
        );
    }

    let doc: Value = resp.json().await?;
    let info = doc.get("info").context("PyPI JSON missing 'info'")?;
    let resolved_name = info
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&pkg_name)
        .to_string();
    let resolved_version = info
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(version_opt.as_deref().unwrap_or("latest"))
        .to_string();

    let urls = doc
        .get("urls")
        .and_then(Value::as_array)
        .context("PyPI JSON missing 'urls' array")?;

    if urls.is_empty() {
        anyhow::bail!(
            "No downloadable distributions found on PyPI for {}=={}",
            resolved_name,
            resolved_version
        );
    }

    // Prefer prebuilt wheel (`bdist_wheel`) when available on PyPI (matching `pip install` behavior,
    // which installs the wheel without downloading or running `sdist/setup.py`),
    // and fall back to `sdist` when no wheel is published.
    let sdist_entry = urls
        .iter()
        .find(|u| u.get("packagetype").and_then(Value::as_str) == Some("sdist"));

    let wheel_entry = spec::select_best_wheel(urls);

    let mut download_targets: Vec<(&str, String)> = Vec::new();
    if let Some(wheel) = wheel_entry {
        if let Some(u) = wheel.get("url").and_then(Value::as_str) {
            download_targets.push(("wheel", u.to_string()));
        }
    } else if let Some(sdist) = sdist_entry {
        if let Some(u) = sdist.get("url").and_then(Value::as_str) {
            download_targets.push(("sdist", u.to_string()));
        }
    }
    if download_targets.is_empty() {
        if let Some(first_url) = urls[0].get("url").and_then(Value::as_str) {
            download_targets.push(("dist", first_url.to_string()));
        }
    }

    let metadata =
        pypi_registry_metadata(fetcher, &pkg_name, &doc, urls.clone(), &resolved_version).await;

    let mut artifact = download_and_extract_pypi_dists(
        fetcher,
        target,
        &resolved_name,
        &resolved_version,
        &download_targets,
        metadata,
    )
    .await?;
    if let Some(req_dist) = info.get("requires_dist").and_then(Value::as_array) {
        for item in req_dist {
            if let Some(spec_str) = item.as_str() {
                if let Some(dep) = spec::parse_pep508_simple(spec_str) {
                    artifact.dependencies.push(dep);
                }
            }
        }
    }
    Ok(artifact)
}
