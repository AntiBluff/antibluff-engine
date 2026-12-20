//! GitHub repository tree downloads and default-branch head resolution.

use super::{api_get, download_bytes};
use crate::{safe_unpack_tar_gz, ArtifactFetcher};
use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

/// SHA of the default branch head (used to pin an un-released repository tree).
pub async fn default_branch_head(
    fetcher: &ArtifactFetcher,
    owner: &str,
    repo: &str,
) -> Result<(String, String)> {
    let repo_doc = api_get(fetcher, &format!("repos/{}/{}", owner, repo)).await?;
    let branch = repo_doc
        .get("default_branch")
        .and_then(|b| b.as_str())
        .unwrap_or("master")
        .to_string();
    let commit = api_get(
        fetcher,
        &format!("repos/{}/{}/commits/{}", owner, repo, branch),
    )
    .await?;
    let sha = commit
        .get("sha")
        .and_then(|s| s.as_str())
        .context("GitHub commit response missing sha")?
        .to_string();
    Ok((branch, sha))
}

/// Codeload tarball URL for a ref (tag, branch, or SHA).
pub fn codeload_tarball_url(owner: &str, repo: &str, reference: &str) -> String {
    format!(
        "https://codeload.github.com/{}/{}/tar.gz/{}",
        owner, repo, reference
    )
}

/// Download a repository tarball and unpack it into `dest`, stripping the single
/// `<repo>-<ref>/` top-level directory GitHub adds so files land directly under `dest`.
pub async fn fetch_repo_tree(
    fetcher: &ArtifactFetcher,
    owner: &str,
    repo: &str,
    reference: &str,
    dest: &Path,
) -> Result<(String, Vec<u8>)> {
    let url = codeload_tarball_url(owner, repo, reference);
    let bytes = download_bytes(fetcher, &url).await?;
    let staging = dest.with_extension("staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    safe_unpack_tar_gz(&bytes, &staging)?;
    fs::create_dir_all(dest)?;

    // Hoist the single top-level directory when present.
    let mut top: Vec<_> = fs::read_dir(&staging)?.filter_map(Result::ok).collect();
    if top.len() == 1 && top[0].path().is_dir() {
        let inner = top.remove(0).path();
        move_entries_to_dest(fs::read_dir(&inner)?.filter_map(Result::ok), dest)?;
    } else {
        move_entries_to_dest(top.into_iter(), dest)?;
    }

    let _ = fs::remove_dir_all(&staging);
    Ok((url, bytes))
}

fn move_entries_to_dest(entries: impl Iterator<Item = fs::DirEntry>, dest: &Path) -> Result<()> {
    for entry in entries {
        let target = dest.join(entry.file_name());
        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_file(&target);
        fs::rename(entry.path(), &target)?;
    }
    Ok(())
}
