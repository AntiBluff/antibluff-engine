//! Obsidian community plugin registry lookup and on-disk index cache.

use crate::ArtifactFetcher;
use anyhow::{Context, Result};
use serde_json::Value;
use std::fs;
use std::path::Path;

const COMMUNITY_PLUGINS_URL: &str =
    "https://raw.githubusercontent.com/obsidianmd/obsidian-releases/HEAD/community-plugins.json";
const COMMUNITY_INDEX_TTL_SECS: u64 = 6 * 60 * 60;

/// Look up `id` in the community registry (cached on disk for a few hours).
pub(super) async fn lookup_community_entry(
    fetcher: &ArtifactFetcher,
    id: &str,
) -> Result<Option<Value>> {
    let list = load_community_index(fetcher).await?;
    let Some(arr) = list.as_array() else {
        return Ok(None);
    };
    let lower = id.to_ascii_lowercase();
    // Exact id first, then repo slug match for `obsidian:owner/repo` inputs.
    if let Some(entry) = arr
        .iter()
        .find(|e| e.get("id").and_then(|v| v.as_str()) == Some(id))
    {
        return Ok(Some(entry.clone()));
    }
    Ok(arr
        .iter()
        .find(|e| {
            e.get("repo")
                .and_then(|v| v.as_str())
                .is_some_and(|r| r.eq_ignore_ascii_case(&lower))
        })
        .cloned())
}

fn read_cached_index(path: &Path) -> Option<Value> {
    let txt = fs::read_to_string(path).ok()?;
    serde_json::from_str::<Value>(&txt).ok()
}

fn is_index_fresh(path: &Path) -> bool {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age.as_secs() < COMMUNITY_INDEX_TTL_SECS)
}

async fn load_community_index(fetcher: &ArtifactFetcher) -> Result<Value> {
    let index_path = fetcher
        .config()
        .cache_dir
        .join("index")
        .join("obsidian_community.json");
    if !fetcher.config().force_refresh && is_index_fresh(&index_path) {
        if let Some(doc) = read_cached_index(&index_path) {
            return Ok(doc);
        }
    }
    tracing::info!("Fetching Obsidian community plugin registry");
    let resp = fetcher.client().get(COMMUNITY_PLUGINS_URL).send().await?;
    if !resp.status().is_success() {
        // Serve a stale index rather than failing outright.
        if let Some(doc) = read_cached_index(&index_path) {
            return Ok(doc);
        }
        anyhow::bail!(
            "Obsidian community registry returned HTTP {}",
            resp.status()
        );
    }
    let text = resp.text().await?;
    let doc: Value = serde_json::from_str(&text).context("community-plugins.json is not JSON")?;
    if let Some(parent) = index_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&index_path, &text);
    Ok(doc)
}
