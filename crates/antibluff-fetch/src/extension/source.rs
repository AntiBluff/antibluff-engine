//! Browser extension store URL/ID classification and download URL resolution.

use crate::ArtifactFetcher;
use anyhow::{Context, Result};
use serde_json::Value;

const DEFAULT_CHROME_PRODVERSION: &str = "135.0.0.0";

#[derive(Debug, Clone)]
pub(super) enum ExtensionSource {
    ChromeWebStore { id: String },
    FirefoxAmo { slug: String },
    EdgeAddons { id: String },
    DirectUrl { url: String },
}

pub(super) fn resolve_extension_source(raw: &str) -> Result<ExtensionSource> {
    if raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'a'..=b'p')) {
        return Ok(ExtensionSource::ChromeWebStore {
            id: raw.to_string(),
        });
    }

    let lower = raw.to_ascii_lowercase();

    if lower.contains("chromewebstore.google.com") || lower.contains("chrome.google.com/webstore") {
        if let Some(id) = find_ascii_run(&lower, 32, |b| matches!(b, b'a'..=b'p')) {
            return Ok(ExtensionSource::ChromeWebStore { id: id.to_string() });
        }
        anyhow::bail!(
            "Could not extract 32-character extension ID from Chrome Web Store URL: {}",
            raw
        );
    }

    if lower.contains("microsoftedge.microsoft.com/addons") {
        if let Some(id) = find_ascii_run(&lower, 32, |b| b.is_ascii_lowercase()) {
            return Ok(ExtensionSource::EdgeAddons { id: id.to_string() });
        }
        anyhow::bail!(
            "Could not extract extension ID from Edge Add-ons URL: {}",
            raw
        );
    }

    if lower.contains("addons.mozilla.org") && !lower.ends_with(".xpi") {
        if let Some(slug) = extract_amo_slug(raw) {
            return Ok(ExtensionSource::FirefoxAmo {
                slug: slug.to_string(),
            });
        }
        anyhow::bail!(
            "Could not extract add-on slug from Firefox AMO URL: {}",
            raw
        );
    }

    if raw.starts_with("http://") || raw.starts_with("https://") {
        return Ok(ExtensionSource::DirectUrl {
            url: raw.to_string(),
        });
    }

    anyhow::bail!(
        "Unrecognized browser extension identifier or URL '{}'. Provide a Chrome Web Store URL, Firefox AMO URL, Edge Add-ons URL, 32-char ID, or direct .crx/.xpi URL.",
        raw
    )
}

pub(super) async fn resolve_download_url(
    fetcher: &ArtifactFetcher,
    source: &ExtensionSource,
) -> Result<(String, String)> {
    match source {
        ExtensionSource::ChromeWebStore { id } => {
            let url = format!(
                "https://clients2.google.com/service/update2/crx?response=redirect&prod=chromecrx&prodversion={}&acceptformat=crx2,crx3&x=id%3D{}%26installsource%3Dondemand%26uc",
                DEFAULT_CHROME_PRODVERSION, id
            );
            Ok((url, id.clone()))
        }
        ExtensionSource::EdgeAddons { id } => {
            let url = format!(
                "https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&x=id%3D{}%26installsource%3Dondemand%26uc",
                id
            );
            Ok((url, id.clone()))
        }
        ExtensionSource::FirefoxAmo { slug } => {
            let api_url = format!("https://addons.mozilla.org/api/v5/addons/addon/{}/", slug);
            tracing::info!("Querying Firefox AMO API: {}", api_url);
            let amo_doc: Value = fetcher
                .client()
                .get(&api_url)
                .send()
                .await
                .with_context(|| format!("Failed to query Firefox AMO API for '{}'", slug))?
                .error_for_status()?
                .json()
                .await?;
            let xpi_url = amo_doc
                .get("current_version")
                .and_then(|cv| cv.get("file"))
                .and_then(|f| f.get("url"))
                .and_then(|u| u.as_str())
                .context("Firefox AMO response missing current_version.file.url")?
                .to_string();
            Ok((xpi_url, slug.clone()))
        }
        ExtensionSource::DirectUrl { url } => Ok((url.clone(), url.clone())),
    }
}

fn find_ascii_run(haystack: &str, len: usize, pred: impl Fn(u8) -> bool) -> Option<&str> {
    let bytes = haystack.as_bytes();
    let pos = bytes
        .windows(len)
        .position(|w| w.iter().all(|&b| pred(b)))?;
    haystack.get(pos..pos + len)
}

fn extract_amo_slug(raw: &str) -> Option<&str> {
    const PREFIX: &str = "/addon/";
    raw.match_indices(PREFIX).find_map(|(idx, _)| {
        let rest = &raw[idx + PREFIX.len()..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        (end > 0).then(|| &rest[..end])
    })
}
