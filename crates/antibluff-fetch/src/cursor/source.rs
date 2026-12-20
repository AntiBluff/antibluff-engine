use crate::{github, safe_unpack_tar_gz};
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CursorSource {
    GitHub { owner: String, repo: String },
    GitLab { owner: String, repo: String },
    Bitbucket { owner: String, repo: String },
}

impl CursorSource {
    pub(super) fn owner_repo_host(&self) -> (&str, &str, &'static str) {
        match self {
            Self::GitHub { owner, repo } => (owner.as_str(), repo.as_str(), "github.com"),
            Self::GitLab { owner, repo } => (owner.as_str(), repo.as_str(), "gitlab.com"),
            Self::Bitbucket { owner, repo } => (owner.as_str(), repo.as_str(), "bitbucket.org"),
        }
    }
}

/// `owner/repo` (GitHub by default), or a GitHub / GitLab / Bitbucket repository URL.
pub(super) fn classify_cursor_source(raw: &str) -> Result<CursorSource> {
    let s = raw
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .trim_start_matches("cursor:");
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
            return Ok(CursorSource::GitLab { owner, repo });
        }
    }
    if lower.contains("bitbucket.org/") || lower.starts_with("bitbucket.org") {
        if let Some((owner, repo)) = owner_repo_after("bitbucket.org/") {
            return Ok(CursorSource::Bitbucket { owner, repo });
        }
    }
    if lower.contains("://") && !lower.contains("github.com") {
        bail!(
            "Unsupported plugin host in '{}': pass a GitHub, GitLab, or Bitbucket repository",
            raw
        );
    }
    // GitHub URL or bare `owner/repo`.
    let (owner, repo) = github::parse_owner_repo(s)
        .with_context(|| format!("Invalid Cursor plugin repository '{}'", raw))?;
    Ok(CursorSource::GitHub { owner, repo })
}

pub(super) fn tarball_url(source: &CursorSource, reference: &str) -> String {
    match source {
        CursorSource::GitHub { owner, repo } => {
            github::codeload_tarball_url(owner, repo, reference)
        }
        CursorSource::GitLab { owner, repo } => format!(
            "https://gitlab.com/{}/{}/-/archive/{}/{}-{}.tar.gz",
            owner, repo, reference, repo, reference
        ),
        CursorSource::Bitbucket { owner, repo } => {
            format!(
                "https://bitbucket.org/{}/{}/get/{}.tar.gz",
                owner, repo, reference
            )
        }
    }
}

/// Unpack a repository tarball into `dest`, hoisting the single `<repo>-<ref>/` root directory
/// every Git host adds so the plugin manifest lands at the extract root.
pub(super) fn unpack_repo_tarball(bytes: &[u8], dest: &Path) -> Result<()> {
    let staging = dest.with_extension("staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    safe_unpack_tar_gz(bytes, &staging)?;
    fs::create_dir_all(dest)?;
    let mut top: Vec<_> = fs::read_dir(&staging)?.filter_map(Result::ok).collect();
    if top.len() == 1 && top[0].path().is_dir() {
        let inner = top.remove(0).path();
        for entry in fs::read_dir(&inner)?.filter_map(Result::ok) {
            let target = dest.join(entry.file_name());
            let _ = fs::remove_dir_all(&target);
            let _ = fs::remove_file(&target);
            fs::rename(entry.path(), &target)?;
        }
    } else {
        for entry in top {
            let target = dest.join(entry.file_name());
            let _ = fs::remove_dir_all(&target);
            let _ = fs::remove_file(&target);
            fs::rename(entry.path(), &target)?;
        }
    }
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

pub(super) fn short_ref(reference: &str) -> String {
    if reference.len() == 40 && reference.chars().all(|c| c.is_ascii_hexdigit()) {
        reference[..12].to_string()
    } else {
        reference.to_string()
    }
}
