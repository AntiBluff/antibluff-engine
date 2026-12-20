//! Shared GitHub access for registries that publish through GitHub releases or repository trees
//! (Obsidian community plugins, Oh My Zsh plugins and themes).
//!
//! All calls are anonymous unless `GITHUB_TOKEN` is set, in which case it is sent as a bearer
//! token to lift the 60-requests-per-hour anonymous rate limit.

mod releases;
mod repo;

pub use releases::{list_releases, previous_release, select_release, Release};
pub use repo::{codeload_tarball_url, default_branch_head, fetch_repo_tree};

use crate::ArtifactFetcher;
use anyhow::{Context, Result};
use serde_json::Value;

/// `owner/repo` parsed from a bare slug or a `github.com` URL.
pub fn parse_owner_repo(input: &str) -> Option<(String, String)> {
    let s = input.trim().trim_end_matches('/').trim_end_matches(".git");
    let path = if let Some(rest) = s.split("github.com/").nth(1) {
        rest
    } else if let Some(rest) = s.strip_prefix("github:") {
        rest
    } else {
        s
    };
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty()
        || repo.is_empty()
        || owner.contains(':')
        || repo.contains(':')
        || owner.contains('@')
    {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

fn apply_auth(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    let req = req.header("Accept", "application/vnd.github+json");
    match std::env::var("GITHUB_TOKEN") {
        Ok(tok) if !tok.trim().is_empty() => req.bearer_auth(tok.trim()),
        _ => req,
    }
}

/// `GET https://api.github.com/{path}` as JSON.
pub async fn api_get(fetcher: &ArtifactFetcher, path: &str) -> Result<Value> {
    let url = format!("https://api.github.com/{}", path.trim_start_matches('/'));
    tracing::debug!("GitHub API {}", url);
    let resp = apply_auth(fetcher.client().get(&url))
        .send()
        .await
        .with_context(|| format!("GitHub API request failed: {}", url))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!(
            "GitHub API returned HTTP {} for {} ({})",
            status,
            url,
            body.chars().take(160).collect::<String>()
        );
    }
    Ok(resp.json().await?)
}

/// Raw file from the default branch (or `reference`) via `raw.githubusercontent.com`.
pub async fn raw_file(
    fetcher: &ArtifactFetcher,
    owner: &str,
    repo: &str,
    reference: &str,
    path: &str,
) -> Result<String> {
    let url = format!(
        "https://raw.githubusercontent.com/{}/{}/{}/{}",
        owner,
        repo,
        reference,
        path.trim_start_matches('/')
    );
    let resp = fetcher.client().get(&url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("GitHub raw returned HTTP {} for {}", resp.status(), url);
    }
    Ok(resp.text().await?)
}

/// Download bytes from any URL (release asset or codeload tarball) with the fetcher client.
pub async fn download_bytes(fetcher: &ArtifactFetcher, url: &str) -> Result<Vec<u8>> {
    tracing::info!("Downloading {}", url);
    let bytes = apply_auth(fetcher.client().get(url))
        .send()
        .await
        .with_context(|| format!("Failed to download {}", url))?
        .error_for_status()?
        .bytes()
        .await?;
    if bytes.is_empty() {
        anyhow::bail!("Empty response from {}", url);
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_repo_parsing() {
        assert_eq!(
            parse_owner_repo("zsh-users/zsh-autosuggestions"),
            Some(("zsh-users".into(), "zsh-autosuggestions".into()))
        );
        assert_eq!(
            parse_owner_repo("https://github.com/argenos/hotkeysplus-obsidian.git"),
            Some(("argenos".into(), "hotkeysplus-obsidian".into()))
        );
        assert_eq!(parse_owner_repo("git"), None);
    }
}
