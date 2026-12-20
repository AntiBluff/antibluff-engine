//! Cursor plugins.
//!
//! Cursor installs plugins straight from Git repositories (the public
//! [cursor.com/marketplace](https://cursor.com/marketplace) lists Git repos, and team
//! marketplaces import GitHub/GitLab/Bitbucket/Azure DevOps URLs). Two manifest formats load:
//! a Cursor Plugin with `.cursor-plugin/plugin.json`, or an
//! [Agent Plugins](https://agent-plugins.org) bundle with a root `plugin.json`. A repository
//! can also be a multi-plugin marketplace carrying `.cursor-plugin/marketplace.json`.
//!
//! The deliverable that gets scanned is the repository tree at the requested ref (tag, branch,
//! or SHA) or the default branch HEAD, exactly what a user's editor clones.

mod manifest;
mod source;

#[cfg(test)]
mod tests;

use crate::{discover_dependencies, github, inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

use self::source::{
    classify_cursor_source, short_ref, tarball_url, unpack_repo_tarball, CursorSource,
};

pub async fn fetch_cursor(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let raw = target
        .source_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&target.name)
        .trim();
    let source = classify_cursor_source(raw)?;
    fetch_repo_plugin(fetcher, target, source).await
}

async fn fetch_repo_plugin(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    source: CursorSource,
) -> Result<ExtractedArtifact> {
    let (owner, repo, host_label) = source.owner_repo_host();
    let mut metadata = BTreeMap::new();

    // Resolve the ref: the requested tag/branch/SHA, else the default branch HEAD.
    let (reference, version_label, download_url) = match target.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => {
            let url = tarball_url(&source, v);
            (v.to_string(), v.to_string(), url)
        }
        _ => match &source {
            CursorSource::GitHub { .. } => {
                let (branch, sha) = github::default_branch_head(fetcher, owner, repo).await?;
                metadata.insert("default_branch".to_string(), Value::String(branch));
                let url = tarball_url(&source, &sha);
                let label = short_ref(&sha);
                (sha, label, url)
            }
            CursorSource::GitLab { .. } | CursorSource::Bitbucket { .. } => {
                let url = tarball_url(&source, "HEAD");
                ("HEAD".to_string(), "HEAD".to_string(), url)
            }
        },
    };
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!("{}/{}", owner, repo)),
    );
    metadata.insert(
        "plugin_repo_host".to_string(),
        Value::String(host_label.to_string()),
    );
    metadata.insert("git_ref".to_string(), Value::String(reference.clone()));

    // Download + unpack (content-addressed, like the other Git-tree fetchers).
    let key = format!("cursor:{}/{}/{}:{}", host_label, owner, repo, reference);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("cursor_{}", sha256_bytes(key.as_bytes())));
    let marker = extract_dir.join(".antibluff_complete");
    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        let bytes = github::download_bytes(fetcher, &download_url).await?;
        unpack_repo_tarball(&bytes, &extract_dir)?;
        let _ = fs::write(&marker, b"ok");
    }

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        bail!(
            "Cursor plugin repository {}/{}@{} unpacked to zero files",
            owner,
            repo,
            reference
        );
    }
    let archive_sha256 = content_hash(&files);

    // Validate the repository is actually a Cursor plugin and read its identity.
    let plugin = manifest::read_plugin_manifest(&extract_dir).with_context(|| {
        format!(
            "Repository {}/{} is not a Cursor plugin: expected `.cursor-plugin/plugin.json`, an Agent Plugins root `plugin.json`, or `.cursor-plugin/marketplace.json`",
            owner, repo
        )
    })?;
    let (resolved_name, resolved_version) =
        manifest::populate_manifest_metadata(plugin, repo, &version_label, &mut metadata);

    let dependencies = discover_dependencies(&extract_dir, Ecosystem::CursorPlugin);

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name,
        resolved_version,
        download_urls: vec![download_url],
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

/// Deterministic hash over the inventoried file set (path + sha256); there is no single
/// archive to hash when the cache is reused.
fn content_hash(files: &[antibluff_core::ArtifactFile]) -> String {
    let mut buf = Vec::new();
    for f in files {
        buf.extend_from_slice(f.relative_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(f.sha256.as_bytes());
        buf.push(0);
    }
    sha256_bytes(&buf)
}
