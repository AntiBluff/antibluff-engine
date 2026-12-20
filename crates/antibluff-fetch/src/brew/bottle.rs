use crate::ArtifactFetcher;
use anyhow::{Context, Result};
use serde_json::{Map, Value};

const MAX_ATTEMPTS_WITHOUT_PROGRESS: u32 = 3;

const BOTTLE_PREFERENCES: &[&str] = &[
    "arm64_sequoia",
    "arm64_sonoma",
    "arm64_ventura",
    "arm64_tahoe",
    "sequoia",
    "sonoma",
    "ventura",
    "x86_64_linux",
    "arm64_linux",
    "all",
];

pub(super) fn is_official_bottle_url(url: &str) -> bool {
    url.starts_with("https://ghcr.io/v2/homebrew/core/")
}

pub(super) fn select_preferred_bottle(
    files: &Map<String, Value>,
) -> Option<(String, String, String)> {
    // Prefer Apple Silicon macOS bottles first, then Intel macOS, then Linux, then "all"
    for &pref in BOTTLE_PREFERENCES {
        if let Some(entry) = files.get(pref) {
            if let Some(url) = entry.get("url").and_then(Value::as_str) {
                let sha = entry
                    .get("sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                return Some((pref.to_string(), url.to_string(), sha));
            }
        }
    }

    // Fallback to first available bottle
    for (tag, entry) in files {
        if let Some(url) = entry.get("url").and_then(Value::as_str) {
            let sha = entry
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            return Some((tag.clone(), url.to_string(), sha));
        }
    }

    None
}

pub(super) async fn download_ghcr_bottle(
    fetcher: &ArtifactFetcher,
    bottle_url: &str,
) -> Result<Vec<u8>> {
    // Extract repository scope from https://ghcr.io/v2/homebrew/core/<pkg>/blobs/sha256:...
    let repo_scope = bottle_url
        .strip_prefix("https://ghcr.io/v2/")
        .and_then(|after_v2| after_v2.split_once("/blobs/"))
        .map(|(repo, _)| repo)
        .unwrap_or("homebrew/core");

    let token_url = format!(
        "https://ghcr.io/token?service=ghcr.io&scope=repository:{}:pull",
        repo_scope
    );

    let token_resp: Value = fetcher
        .client()
        .get(&token_url)
        .send()
        .await
        .context("Failed to request anonymous GHCR token for Homebrew bottle")?
        .error_for_status()?
        .json()
        .await?;

    let token = token_resp
        .get("token")
        .and_then(Value::as_str)
        .context("GHCR token response missing 'token' field")?;

    // A large bottle over a slow or flaky link rarely arrives in one piece. When the connection
    // drops, ask for the rest (`Range`) instead of starting over; give up only when several
    // attempts in a row bring nothing new. The caller checks the SHA-256 of the result.
    let mut bytes: Vec<u8> = Vec::new();
    let mut attempts_without_progress = 0;
    loop {
        let have = bytes.len();
        match download_bottle_part(fetcher, bottle_url, token, &mut bytes).await {
            Ok(()) => return Ok(bytes),
            Err(error) => {
                if bytes.len() > have {
                    attempts_without_progress = 0;
                } else {
                    attempts_without_progress += 1;
                }
                if attempts_without_progress >= MAX_ATTEMPTS_WITHOUT_PROGRESS {
                    return Err(error.context(format!(
                        "Failed to download bottle blob from {} ({} bytes received)",
                        bottle_url,
                        bytes.len()
                    )));
                }
                tracing::warn!(
                    "Bottle download from {} interrupted at {} bytes ({:#}); resuming",
                    bottle_url,
                    bytes.len(),
                    error
                );
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
}

/// Append what is still missing of the bottle to `bytes`. An error leaves the bytes received so
/// far in place.
async fn download_bottle_part(
    fetcher: &ArtifactFetcher,
    bottle_url: &str,
    token: &str,
    bytes: &mut Vec<u8>,
) -> Result<()> {
    let mut request = fetcher.client().get(bottle_url).bearer_auth(token).header(
        "Accept",
        "application/vnd.oci.image.layer.v1.tar+gzip, application/octet-stream",
    );
    if !bytes.is_empty() {
        request = request.header("Range", format!("bytes={}-", bytes.len()));
    }
    let mut response = request.send().await?.error_for_status()?;
    // A server that ignores `Range` sends the whole blob again.
    if !bytes.is_empty() && response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        bytes.clear();
    }
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() as u64 + chunk.len() as u64 > crate::MAX_TOTAL_ARCHIVE_BYTES {
            anyhow::bail!(
                "bottle is larger than the {} MB archive limit",
                crate::MAX_TOTAL_ARCHIVE_BYTES / (1024 * 1024)
            );
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(())
}
