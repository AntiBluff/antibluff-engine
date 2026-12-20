use crate::ArtifactFetcher;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

const MARKETPLACE_QUERY_URL: &str =
    "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery";
const MARKETPLACE_VSPACKAGE_URL: &str =
    "https://marketplace.visualstudio.com/_apis/public/gallery/publishers";

/// Asset type of the downloadable VSIX inside a marketplace `extensionquery` response.
pub(super) const VSIX_ASSET_TYPE: &str = "Microsoft.VisualStudio.Services.VSIXPackage";
pub(super) const VSIX_SIGNATURE_ASSET_TYPE: &str = "Microsoft.VisualStudio.Services.VsixSignature";

/// One gallery speaking the VS Code `extensionquery` protocol.
pub(super) struct Gallery {
    /// `extensionquery` endpoint.
    pub(super) query_url: &'static str,
    /// `.../publishers/{p}/vsextensions/{n}/{v}/vspackage` download fallback base.
    pub(super) vspackage_base: &'static str,
    /// Human name for error messages.
    pub(super) label: &'static str,
    /// `marketplace_source` provenance recorded in the artifact metadata.
    pub(super) source_id: &'static str,
}

pub(super) const VISUAL_STUDIO_MARKETPLACE: Gallery = Gallery {
    query_url: MARKETPLACE_QUERY_URL,
    vspackage_base: MARKETPLACE_VSPACKAGE_URL,
    label: "Visual Studio Marketplace",
    source_id: "visualstudio-marketplace",
};

/// Cursor's default gallery: a marketplace mirror running the same `extensionquery`
/// protocol, and the only public registry of Cursor's own `anysphere.*` extensions.
/// Verified against the live service: the query body and flags are identical, and both
/// the VSIX asset URLs and the `vspackage` endpoint serve a plain ZIP (the asset URLs
/// redirect to `downloads.cursor.com`).
pub(super) const CURSOR_GALLERY: Gallery = Gallery {
    query_url: "https://marketplace.cursorapi.com/_apis/public/gallery/extensionquery",
    vspackage_base: "https://marketplace.cursorapi.com/_apis/public/gallery/publishers",
    label: "Cursor gallery",
    source_id: "cursor-gallery",
};

pub(super) struct MarketplaceExtension {
    /// Raw extension document from `extensionquery`.
    pub(super) doc: Value,
    pub(super) versions: Vec<Value>,
}

impl MarketplaceExtension {
    pub(super) fn publisher_name(&self) -> &str {
        self.doc
            .get("publisher")
            .and_then(|p| p.get("publisherName"))
            .and_then(Value::as_str)
            .unwrap_or_default()
    }
}

pub(super) async fn gallery_lookup(
    fetcher: &ArtifactFetcher,
    gallery: &Gallery,
    publisher: &str,
    name: &str,
) -> Result<Option<MarketplaceExtension>> {
    // NOTE: filterType 7 accepts only `publisher.name`; an `@version` suffix returns zero
    // results (verified against the live service), so the requested version is selected
    // from the returned version list instead. Cursor's gallery mirror accepts the same
    // body and flags.
    let value = format!("{}.{}", publisher, name);
    let body = json!({
        "filters": [{ "criteria": [{ "filterType": 7, "value": value }] }],
        "flags": 914
    });
    let resp = fetcher
        .client()
        .post(gallery.query_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json;api-version=6.1-preview.1")
        .json(&body)
        .send()
        .await
        .with_context(|| format!("{} query failed", gallery.label))?;
    let status = resp.status();
    if !status.is_success() {
        bail!(
            "{} query returned HTTP {} for {}.{}",
            gallery.label,
            status,
            publisher,
            name
        );
    }
    let doc: Value = resp
        .json()
        .await
        .with_context(|| format!("{} query response was not JSON", gallery.label))?;
    let Some(ext) = doc
        .get("results")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|r| r.get("extensions"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
    else {
        return Ok(None);
    };
    let versions: Vec<Value> = ext
        .get("versions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if versions.is_empty() {
        return Ok(None);
    }
    Ok(Some(MarketplaceExtension { doc: ext, versions }))
}

/// Pick the version entry to scan: the exact requested version when given, else the newest
/// version line that is not a preview. Within one version line prefer the platform-neutral
/// package (no `targetPlatform` / `universal`) over per-OS builds.
pub(super) fn select_version<'a>(
    versions: &'a [Value],
    requested: Option<&str>,
) -> Option<&'a Value> {
    let group_key =
        |v: &'a Value| -> &'a str { v.get("version").and_then(Value::as_str).unwrap_or_default() };
    let mut chosen_group: Option<&str> = None;
    if let Some(want) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        for v in versions {
            if group_key(v) == want {
                chosen_group = Some(group_key(v));
                break;
            }
        }
    } else {
        for v in versions {
            let group = group_key(v);
            let is_preview = v
                .get("flags")
                .and_then(Value::as_str)
                .is_some_and(|f| f.to_ascii_lowercase().contains("preview"));
            if !is_preview {
                chosen_group = Some(group);
                break;
            }
            if chosen_group.is_none() {
                chosen_group = Some(group);
            }
        }
    }
    let group = chosen_group?;
    versions
        .iter()
        .filter(|v| group_key(v) == group)
        .min_by_key(|v| {
            let tp = v
                .get("targetPlatform")
                .and_then(Value::as_str)
                .unwrap_or_default();
            // 0 = no targetPlatform (universal), 1 = "universal", 2 = anything else.
            match tp {
                "" => 0,
                "universal" => 1,
                _ => 2,
            }
        })
}

/// Distinct version strings in first-seen order with their newest `lastUpdated`.
pub(super) fn distinct_versions(versions: &[Value]) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for v in versions {
        let Some(ver) = v.get("version").and_then(Value::as_str) else {
            continue;
        };
        let updated = v
            .get("lastUpdated")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match out.iter_mut().find(|(existing, _)| *existing == ver) {
            Some((_, ts)) => {
                if ts.is_empty() {
                    *ts = updated;
                }
            }
            None => out.push((ver, updated)),
        }
    }
    out
}

pub(super) fn version_asset_url(entry: &Value, asset_type: &str) -> Option<String> {
    entry
        .get("files")
        .and_then(Value::as_array)
        .and_then(|files| {
            files
                .iter()
                .find(|f| {
                    f.get("assetType").and_then(Value::as_str) == Some(asset_type)
                        && f.get("source")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty())
                })
                .and_then(|f| f.get("source"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
}

pub(super) fn vspackage_download_url(
    gallery: &Gallery,
    publisher: &str,
    name: &str,
    version: &str,
) -> String {
    format!(
        "{}/{}/vsextensions/{}/{}/vspackage",
        gallery.vspackage_base, publisher, name, version
    )
}
