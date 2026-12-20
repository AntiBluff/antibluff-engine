//! ComfyUI workflows and custom node packs.
//!
//! Supports:
//! - Direct HTTP(S) workflow URLs (`.json`, `.png`, `.zip`, `.tar.gz`, `.tgz`) via `comfyui:<url>`
//! - Git repositories (`comfyui:<owner>/<repo>[@<ref>]` or GitHub/GitLab/Bitbucket URLs)
//! - Comfy Registry node pages (`https://registry.comfy.org/nodes/<slug>`)

use crate::{
    discover_dependencies, github, infer_package_name_and_version, inventory_directory,
    safe_unpack_tar_gz, safe_unpack_zip, sha256_bytes, unpack_nested_archives, ArtifactFetcher,
    MAX_SINGLE_FILE_BYTES,
};
use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

pub async fn fetch_comfyui(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let raw = target
        .source_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&target.name)
        .trim();

    let lower = raw.to_ascii_lowercase();
    if lower.contains("registry.comfy.org/nodes/") || lower.contains("comfyregistry.org/nodes/") {
        return fetch_comfy_registry_node(fetcher, target).await;
    }

    if lower.starts_with("http://") || lower.starts_with("https://") {
        let is_git_repo_root = (lower.contains("github.com/")
            || lower.contains("gitlab.com/")
            || lower.contains("bitbucket.org/"))
            && !lower.contains("/raw/")
            && !lower.contains("/blob/")
            && !lower.ends_with(".json")
            && !lower.ends_with(".png")
            && !lower.ends_with(".zip")
            && !lower.ends_with(".tar.gz")
            && !lower.ends_with(".tgz");
        if !is_git_repo_root {
            return fetch_direct_url(fetcher, target, raw).await;
        }
    }

    fetch_git_repo(fetcher, target, raw).await
}

async fn fetch_comfy_registry_node(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let slug = target.name.trim();
    if slug.is_empty() {
        bail!("Empty ComfyUI Registry node slug");
    }
    let api_url = format!("https://api.comfy.org/nodes/{slug}");
    let doc: Value = fetcher
        .client()
        .get(&api_url)
        .send()
        .await
        .with_context(|| format!("Failed to query Comfy Registry API: {api_url}"))?
        .error_for_status()
        .with_context(|| format!("Comfy Registry API error for '{slug}'"))?
        .json()
        .await?;

    if let Some(download_url) = doc
        .pointer("/latest_version/downloadUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
    {
        return fetch_direct_url(fetcher, target, download_url).await;
    }
    if let Some(repo_url) = doc
        .get("repository")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fetch_git_repo(fetcher, target, repo_url).await;
    }
    bail!("Comfy Registry node '{slug}' has neither downloadUrl nor repository")
}

async fn fetch_direct_url(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    url: &str,
) -> Result<ExtractedArtifact> {
    let bytes = fetcher
        .client()
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to fetch ComfyUI artifact from {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching ComfyUI artifact from {url}"))?
        .bytes()
        .await?;
    if bytes.is_empty() {
        bail!("ComfyUI URL '{url}' returned 0 bytes");
    }
    if bytes.len() as u64 > MAX_SINGLE_FILE_BYTES {
        bail!("ComfyUI artifact '{url}' exceeds MAX_SINGLE_FILE_BYTES");
    }

    let archive_sha256 = sha256_bytes(&bytes);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("comfyui_{archive_sha256}"));
    let marker = extract_dir.join(".antibluff_complete");

    let url_path = url.split(['?', '#']).next().unwrap_or(url);
    let file_name = url_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("workflow.json");
    let lower_name = file_name.to_ascii_lowercase();

    let mut metadata = BTreeMap::new();
    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        if lower_name.ends_with(".zip") || bytes.starts_with(b"PK\x03\x04") {
            safe_unpack_zip(&bytes, &extract_dir)?;
        } else if lower_name.ends_with(".tgz")
            || lower_name.ends_with(".tar.gz")
            || (bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b)
        {
            safe_unpack_tar_gz(&bytes, &extract_dir)?;
        } else {
            fs::write(extract_dir.join(file_name), &bytes)?;
        }
        let nested_anomalies = unpack_nested_archives(&extract_dir, 2)?;
        if !nested_anomalies.is_empty() {
            metadata.insert(
                "nested_archive_anomalies".to_string(),
                serde_json::json!(nested_anomalies),
            );
        }
        fs::write(&marker, b"ok")?;
    }

    let files = inventory_directory(&extract_dir)?;
    let dependencies = discover_dependencies(&extract_dir, Ecosystem::ComfyUi);
    let (resolved_name, resolved_version) =
        infer_package_name_and_version(&files, file_name, target.version.as_deref());

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name,
        resolved_version,
        download_urls: vec![url.to_string()],
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

async fn fetch_git_repo(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    raw: &str,
) -> Result<ExtractedArtifact> {
    let cleaned = raw
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .trim_start_matches("comfyui:")
        .trim_start_matches("comfy:");
    let (owner, repo) = github::parse_owner_repo(cleaned)
        .with_context(|| format!("Invalid ComfyUI repository or workflow target '{raw}'"))?;

    let mut metadata = BTreeMap::new();
    let (reference, version_label) = match target.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => (v.to_string(), v.to_string()),
        _ => {
            let (branch, sha) = github::default_branch_head(fetcher, &owner, &repo).await?;
            metadata.insert("default_branch".to_string(), Value::String(branch));
            let short = if sha.len() >= 12 {
                sha[..12].to_string()
            } else {
                sha.clone()
            };
            (sha, short)
        }
    };
    let download_url = github::codeload_tarball_url(&owner, &repo, &reference);
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!("{owner}/{repo}")),
    );
    metadata.insert("git_ref".to_string(), Value::String(reference.clone()));

    let key = format!("comfyui:{owner}/{repo}:{reference}");
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("comfyui_{}", sha256_bytes(key.as_bytes())));
    let marker = extract_dir.join(".antibluff_complete");
    let archive_sha256 = if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        let bytes = github::download_bytes(fetcher, &download_url).await?;
        let sha = sha256_bytes(&bytes);
        safe_unpack_tar_gz(&bytes, &extract_dir)?;
        fs::write(&marker, sha.as_bytes())?;
        sha
    } else {
        fs::read_to_string(&marker)
            .ok()
            .filter(|s| s.len() == 64)
            .unwrap_or_else(|| sha256_bytes(key.as_bytes()))
    };

    let files = inventory_directory(&extract_dir)?;
    let dependencies = discover_dependencies(&extract_dir, Ecosystem::ComfyUi);
    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: format!("{owner}/{repo}"),
        resolved_version: version_label,
        download_urls: vec![download_url],
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}
