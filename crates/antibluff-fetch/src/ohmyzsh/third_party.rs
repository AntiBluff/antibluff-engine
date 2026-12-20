//! Third-party Oh My Zsh plugins and themes hosted as GitHub repositories.

use super::{content_hash, short_ref};
use crate::{github, inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

/// Third-party plugin: a release tag when one is requested or exists, otherwise the default
/// branch head (most zsh plugins are installed by `git clone` and never tag releases).
pub(super) async fn fetch_third_party(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    owner: &str,
    repo: &str,
) -> Result<ExtractedArtifact> {
    let mut metadata = BTreeMap::new();
    let releases = github::list_releases(fetcher, owner, repo)
        .await
        .unwrap_or_default();
    let (reference, version_label) = match target.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => {
            // Prefer an exact tag match so `@0.7.0` maps to `v0.7.0`.
            let tag = github::select_release(&releases, Some(v))
                .map(|r| r.tag.clone())
                .unwrap_or_else(|| v.to_string());
            (tag.clone(), tag)
        }
        _ => {
            if let Some(rel) = github::select_release(&releases, None) {
                if let Some(prev) = github::previous_release(&releases, rel) {
                    metadata.insert(
                        "previous_version".to_string(),
                        Value::String(prev.tag.clone()),
                    );
                }
                if let Some(ts) = &rel.published_at {
                    metadata.insert("published_at".to_string(), Value::String(ts.clone()));
                }
                (rel.tag.clone(), rel.tag.clone())
            } else {
                let (branch, sha) = github::default_branch_head(fetcher, owner, repo).await?;
                metadata.insert("default_branch".to_string(), Value::String(branch));
                let short = short_ref(&sha);
                (sha, short)
            }
        }
    };
    metadata.insert(
        "version_count".to_string(),
        Value::Number(serde_json::Number::from(releases.len() as u64)),
    );

    let key = format!("omz:repo:{}/{}:{}", owner, repo, reference);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("omz_{}", sha256_bytes(key.as_bytes())));
    let marker = extract_dir.join(".antibluff_complete");
    let url = github::codeload_tarball_url(owner, repo, &reference);
    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        github::fetch_repo_tree(fetcher, owner, repo, &reference, &extract_dir).await?;
        let _ = fs::write(&marker, b"ok");
    }

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        anyhow::bail!(
            "Repository {}/{}@{} unpacked to zero files",
            owner,
            repo,
            reference
        );
    }
    let archive_sha256 = content_hash(&files);

    metadata.insert("is_builtin".to_string(), Value::Bool(false));
    metadata.insert(
        "is_theme".to_string(),
        Value::Bool(
            files
                .iter()
                .any(|f| f.relative_path.ends_with(".zsh-theme"))
                && !files
                    .iter()
                    .any(|f| f.relative_path.ends_with(".plugin.zsh")),
        ),
    );
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!("{}/{}", owner, repo)),
    );
    metadata.insert("git_ref".to_string(), Value::String(reference));

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: format!("{}/{}", owner, repo),
        resolved_version: version_label,
        download_urls: vec![url],
        archive_sha256,
        extract_dir,
        files,
        dependencies: vec![],
        metadata,
    })
}
