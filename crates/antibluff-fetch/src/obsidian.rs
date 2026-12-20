//! Obsidian community plugins.
//!
//! The registry is `obsidianmd/obsidian-releases/community-plugins.json` (plugin id -> GitHub
//! repo). Obsidian installs a plugin by downloading the `manifest.json`, `main.js`, and optional
//! `styles.css` assets attached to a GitHub release whose tag equals the manifest version, so the
//! release assets (not the repository source) are the deliverable that gets scanned.

mod registry;
mod release;

use crate::{github, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;

use registry::lookup_community_entry;
use release::{download_and_extract_release, parse_release, release_api_url};

pub async fn fetch_obsidian(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let requested = target.name.trim();
    let mut metadata = BTreeMap::new();

    // 1. Resolve the plugin id to a repository through the community registry, or accept a bare
    //    `owner/repo` for plugins that are not (yet) listed.
    let (plugin_id, owner, repo) = match lookup_community_entry(fetcher, requested).await? {
        Some(entry) => {
            let repo_slug = entry
                .get("repo")
                .and_then(|r| r.as_str())
                .context("community-plugins.json entry missing `repo`")?;
            let (owner, repo) = github::parse_owner_repo(repo_slug)
                .with_context(|| format!("Invalid repo slug '{}' in registry", repo_slug))?;
            let id = entry
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or(requested)
                .to_string();
            metadata.insert("community_entry".to_string(), entry);
            metadata.insert(
                "listed_in_community_registry".to_string(),
                Value::Bool(true),
            );
            (id, owner, repo)
        }
        None => {
            let Some((owner, repo)) = github::parse_owner_repo(requested) else {
                anyhow::bail!(
                    "Obsidian plugin '{}' is not in community-plugins.json; pass `obsidian:<owner>/<repo>` for an unlisted plugin",
                    requested
                );
            };
            metadata.insert(
                "listed_in_community_registry".to_string(),
                Value::Bool(false),
            );
            (repo.clone(), owner, repo)
        }
    };
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!("{}/{}", owner, repo)),
    );

    // 2. Pick the release.
    let releases = github::list_releases(fetcher, &owner, &repo).await?;
    if releases.is_empty() {
        anyhow::bail!(
            "Repository {}/{} has no GitHub releases; Obsidian cannot install it",
            owner,
            repo
        );
    }
    let selected =
        github::select_release(&releases, target.version.as_deref()).with_context(|| {
            format!(
                "Release '{}' not found for Obsidian plugin {} ({}/{})",
                target.version.as_deref().unwrap_or("latest"),
                plugin_id,
                owner,
                repo
            )
        })?;
    metadata.insert(
        "release_tag".to_string(),
        Value::String(selected.tag.clone()),
    );
    if let Some(ts) = &selected.published_at {
        metadata.insert("published_at".to_string(), Value::String(ts.clone()));
    }
    metadata.insert(
        "version_count".to_string(),
        Value::Number(serde_json::Number::from(releases.len() as u64)),
    );
    if let Some(oldest) = releases.last().and_then(|r| r.published_at.as_ref()) {
        metadata.insert(
            "first_published_at".to_string(),
            Value::String(oldest.clone()),
        );
    }
    if let Some(prev) = github::previous_release(&releases, selected) {
        metadata.insert(
            "previous_version".to_string(),
            Value::String(prev.tag.trim_start_matches(['v', 'V']).to_string()),
        );
        if let Some(ts) = &prev.published_at {
            metadata.insert(
                "previous_published_at".to_string(),
                Value::String(ts.clone()),
            );
        }
        metadata.insert(
            "previous_download_url".to_string(),
            Value::String(release_api_url(&owner, &repo, &prev.tag)),
        );
    }

    download_and_extract_release(
        fetcher,
        target,
        &plugin_id,
        selected.tag.trim_start_matches(['v', 'V']),
        selected,
        metadata,
    )
    .await
}

/// Entry point used by `fetch_previous_version`: `release_url` is the releases-by-tag API URL
/// recorded in `metadata.previous_download_url`.
pub(crate) async fn download_and_extract_obsidian_release(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    plugin_id: &str,
    version: &str,
    release_url: &str,
    metadata: BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    let path = release_url
        .strip_prefix("https://api.github.com/")
        .with_context(|| format!("Unexpected Obsidian release URL {}", release_url))?;
    let doc = github::api_get(fetcher, path).await?;
    let rel = parse_release(&doc).context("Could not parse GitHub release")?;
    download_and_extract_release(fetcher, target, plugin_id, version, &rel, metadata).await
}
