//! GitHub Releases listing, selection, and previous-release lookup.

use super::api_get;
use crate::ArtifactFetcher;
use anyhow::{Context, Result};
use serde_json::Value;

/// A release with its downloadable assets.
#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    pub published_at: Option<String>,
    pub prerelease: bool,
    pub tarball_url: Option<String>,
    /// `(asset_name, browser_download_url)`
    pub assets: Vec<(String, String)>,
}

fn release_from_json(v: &Value) -> Option<Release> {
    let tag = v.get("tag_name")?.as_str()?.to_string();
    let assets = v
        .get("assets")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    Some((
                        a.get("name")?.as_str()?.to_string(),
                        a.get("browser_download_url")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Release {
        tag,
        published_at: v
            .get("published_at")
            .and_then(|p| p.as_str())
            .map(str::to_string),
        prerelease: v
            .get("prerelease")
            .and_then(|p| p.as_bool())
            .unwrap_or(false),
        tarball_url: v
            .get("tarball_url")
            .and_then(|t| t.as_str())
            .map(str::to_string),
        assets,
    })
}

/// Up to 100 most recent releases (drafts excluded), newest first.
pub async fn list_releases(
    fetcher: &ArtifactFetcher,
    owner: &str,
    repo: &str,
) -> Result<Vec<Release>> {
    let doc = api_get(
        fetcher,
        &format!("repos/{}/{}/releases?per_page=100", owner, repo),
    )
    .await?;
    let arr = doc
        .as_array()
        .context("GitHub releases response was not an array")?;
    Ok(arr
        .iter()
        .filter(|r| !r.get("draft").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter_map(release_from_json)
        .collect())
}

/// Pick the release matching `requested` (tag with or without a leading `v`), or the latest
/// non-prerelease (falling back to the newest of any kind) when `requested` is `None`.
pub fn select_release<'a>(releases: &'a [Release], requested: Option<&str>) -> Option<&'a Release> {
    match requested {
        Some(req) => {
            let want = req.trim().trim_start_matches(['v', 'V']);
            releases
                .iter()
                .find(|r| r.tag.trim_start_matches(['v', 'V']) == want)
        }
        None => releases
            .iter()
            .find(|r| !r.prerelease)
            .or_else(|| releases.first()),
    }
}

/// Release that precedes `current` in version order (see [`crate::previous_release`]).
pub fn previous_release<'a>(releases: &'a [Release], current: &Release) -> Option<&'a Release> {
    let picked = crate::previous_release(
        &current.tag,
        current.published_at.as_deref(),
        releases
            .iter()
            .map(|r| (r.tag.as_str(), r.published_at.as_deref())),
    )?;
    releases.iter().find(|r| r.tag == picked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_selection() {
        let rel = |tag: &str, pre: bool| Release {
            tag: tag.into(),
            published_at: None,
            prerelease: pre,
            tarball_url: None,
            assets: vec![],
        };
        let rels = vec![
            rel("v2.0.0-rc1", true),
            rel("v1.2.0", false),
            rel("1.1.0", false),
        ];
        assert_eq!(select_release(&rels, None).unwrap().tag, "v1.2.0");
        assert_eq!(select_release(&rels, Some("1.1.0")).unwrap().tag, "1.1.0");
        assert_eq!(select_release(&rels, Some("v1.1.0")).unwrap().tag, "1.1.0");
        assert!(select_release(&rels, Some("9.9.9")).is_none());
        let cur = select_release(&rels, None).unwrap();
        assert_eq!(previous_release(&rels, cur).unwrap().tag, "1.1.0");
    }
}
