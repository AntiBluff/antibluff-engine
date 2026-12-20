//! Neovim / Vim plugins.
//!
//! Neovim plugin managers (`lazy.nvim`, `packer.nvim`, `vim-plug`, `mini.deps`) install plugins
//! directly from Git repositories (`owner/repo[@ref]` on GitHub, GitLab, or Bitbucket). The
//! scanned artifact is the repository tree at the requested tag/branch/SHA, latest GitHub
//! release, or default branch HEAD.

use crate::{
    discover_dependencies, github, inventory_directory, safe_unpack_tar_gz, sha256_bytes,
    ArtifactFetcher,
};
use antibluff_core::{ArtifactFile, Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
enum NeovimSource {
    GitHub { owner: String, repo: String },
    GitLab { owner: String, repo: String },
    Bitbucket { owner: String, repo: String },
}

impl NeovimSource {
    fn owner_repo_host(&self) -> (&str, &str, &'static str) {
        match self {
            Self::GitHub { owner, repo } => (owner.as_str(), repo.as_str(), "github.com"),
            Self::GitLab { owner, repo } => (owner.as_str(), repo.as_str(), "gitlab.com"),
            Self::Bitbucket { owner, repo } => (owner.as_str(), repo.as_str(), "bitbucket.org"),
        }
    }
}

fn classify_source(raw: &str) -> Result<NeovimSource> {
    let s = raw
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .trim_start_matches("nvim:")
        .trim_start_matches("neovim:");
    let lower = s.to_ascii_lowercase();

    let owner_repo_after = |marker: &str| -> Option<(String, String)> {
        let after = s.split(marker).nth(1)?;
        let mut parts = after.split('/').filter(|p| !p.is_empty());
        let owner = parts.next()?.trim().to_string();
        let repo = parts
            .next()?
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        (!owner.is_empty() && !repo.is_empty()).then_some((owner, repo))
    };

    if lower.contains("gitlab.com/") || lower.starts_with("gitlab.com") {
        if let Some((owner, repo)) = owner_repo_after("gitlab.com/") {
            return Ok(NeovimSource::GitLab { owner, repo });
        }
    }
    if lower.contains("bitbucket.org/") || lower.starts_with("bitbucket.org") {
        if let Some((owner, repo)) = owner_repo_after("bitbucket.org/") {
            return Ok(NeovimSource::Bitbucket { owner, repo });
        }
    }
    if lower.contains("://") && !lower.contains("github.com") {
        bail!(
            "Unsupported Neovim plugin host in '{}': pass a GitHub, GitLab, or Bitbucket repository",
            raw
        );
    }
    let (owner, repo) = github::parse_owner_repo(s)
        .with_context(|| format!("Invalid Neovim plugin repository '{}'", raw))?;
    Ok(NeovimSource::GitHub { owner, repo })
}

fn tarball_url(source: &NeovimSource, reference: &str) -> String {
    match source {
        NeovimSource::GitHub { owner, repo } => {
            github::codeload_tarball_url(owner, repo, reference)
        }
        NeovimSource::GitLab { owner, repo } => format!(
            "https://gitlab.com/{}/{}/-/archive/{}/{}-{}.tar.gz",
            owner, repo, reference, repo, reference
        ),
        NeovimSource::Bitbucket { owner, repo } => format!(
            "https://bitbucket.org/{}/{}/get/{}.tar.gz",
            owner, repo, reference
        ),
    }
}

pub async fn fetch_neovim(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let raw = target
        .source_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&target.name)
        .trim();
    let source = classify_source(raw)?;
    let (owner, repo, host_label) = source.owner_repo_host();
    let mut metadata = BTreeMap::new();

    let (reference, version_label, download_url) = match &source {
        NeovimSource::GitHub { owner, repo } => {
            let releases = github::list_releases(fetcher, owner, repo)
                .await
                .unwrap_or_default();
            metadata.insert(
                "version_count".to_string(),
                Value::Number(serde_json::Number::from(releases.len() as u64)),
            );
            let (r, label) = match target.version.as_deref().map(str::trim) {
                Some(v) if !v.is_empty() => {
                    let tag = github::select_release(&releases, Some(v))
                        .map(|rel| rel.tag.clone())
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
                        let (branch, sha) =
                            github::default_branch_head(fetcher, owner, repo).await?;
                        metadata.insert("default_branch".to_string(), Value::String(branch));
                        let short = short_ref(&sha);
                        (sha, short)
                    }
                }
            };
            let url = tarball_url(&source, &r);
            (r, label, url)
        }
        NeovimSource::GitLab { .. } | NeovimSource::Bitbucket { .. } => {
            let r = target
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("HEAD")
                .to_string();
            let url = tarball_url(&source, &r);
            (r.clone(), r, url)
        }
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

    let key = format!("nvim:{}/{}/{}:{}", host_label, owner, repo, reference);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("nvim_{}", sha256_bytes(key.as_bytes())));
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
            "Neovim plugin repository {}/{}@{} unpacked to zero files",
            owner,
            repo,
            reference
        );
    }
    let archive_sha256 = content_hash(&files);
    let dependencies = discover_dependencies(&extract_dir, Ecosystem::NeovimPlugin);

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: format!("{}/{}", owner, repo),
        resolved_version: version_label,
        download_urls: vec![download_url],
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

fn unpack_repo_tarball(bytes: &[u8], dest: &Path) -> Result<()> {
    let staging = dest.with_extension("staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    safe_unpack_tar_gz(bytes, &staging)?;

    let top_entries: Vec<_> = fs::read_dir(&staging)?.filter_map(Result::ok).collect();
    let src_root = if top_entries.len() == 1 && top_entries[0].path().is_dir() {
        top_entries[0].path()
    } else {
        staging.clone()
    };
    copy_dir_recursive(&src_root, dest)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)?.filter_map(Result::ok) {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        if ty.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

fn short_ref(reference: &str) -> String {
    if reference.len() == 40 && reference.chars().all(|c| c.is_ascii_hexdigit()) {
        reference[..12].to_string()
    } else {
        reference.to_string()
    }
}

fn content_hash(files: &[ArtifactFile]) -> String {
    let mut buf = Vec::new();
    for f in files {
        buf.extend_from_slice(f.relative_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(f.sha256.as_bytes());
        buf.push(0);
    }
    sha256_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_neovim_sources() {
        assert_eq!(
            classify_source("nvim-telescope/telescope.nvim").unwrap(),
            NeovimSource::GitHub {
                owner: "nvim-telescope".into(),
                repo: "telescope.nvim".into(),
            }
        );
        assert_eq!(
            classify_source("https://gitlab.com/acme/my-plugin.nvim.git").unwrap(),
            NeovimSource::GitLab {
                owner: "acme".into(),
                repo: "my-plugin.nvim".into(),
            }
        );
        assert_eq!(
            classify_source("https://bitbucket.org/acme/vim-foo").unwrap(),
            NeovimSource::Bitbucket {
                owner: "acme".into(),
                repo: "vim-foo".into(),
            }
        );
    }
}
