use super::archive::{normalize_vsix_bytes, unpack_vsix};
use super::marketplace::{
    distinct_versions, select_version, version_asset_url, vspackage_download_url, Gallery,
    MarketplaceExtension, VSIX_ASSET_TYPE, VSIX_SIGNATURE_ASSET_TYPE,
};
use crate::{github, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::{Number, Value};
use std::collections::BTreeMap;

#[allow(clippy::too_many_arguments)]
pub(super) async fn build_marketplace_artifact(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    publisher: &str,
    name: &str,
    ext: &MarketplaceExtension,
    version_entry: &Value,
    gallery: &Gallery,
) -> Result<ExtractedArtifact> {
    let version = version_entry
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut metadata = collect_marketplace_metadata(ext, version_entry, gallery);

    // Earlier releases for the provenance diff: `previous_*` (the release before this one) and
    // `established_*` (the newest release that has been public for >= 30 days).
    let distinct = distinct_versions(&ext.versions);
    let current_ts = distinct
        .iter()
        .find(|(v, _)| *v == version)
        .map(|(_, ts)| *ts);
    let candidates = || distinct.iter().map(|(v, ts)| (*v, Some(*ts)));

    let mut previous: Option<&str> = None;
    if let Some(prev) = crate::previous_release(version, current_ts, candidates()) {
        if record_earlier_release_meta(
            "previous",
            prev,
            &ext.versions,
            gallery,
            publisher,
            name,
            &mut metadata,
        ) {
            previous = Some(prev);
        }
    }
    let cutoff = crate::established_cutoff();
    if let Some(est) = crate::established_release(version, current_ts, &cutoff, candidates()) {
        if previous != Some(est) {
            record_earlier_release_meta(
                "established",
                est,
                &ext.versions,
                gallery,
                publisher,
                name,
                &mut metadata,
            );
        }
    }

    let download_url = version_asset_url(version_entry, VSIX_ASSET_TYPE)
        .unwrap_or_else(|| vspackage_download_url(gallery, publisher, name, version));
    let bytes = github::download_bytes(fetcher, &download_url).await?;
    let vsix = normalize_vsix_bytes(&bytes).with_context(|| {
        format!(
            "Downloaded {} is neither a ZIP nor a gzip stream",
            download_url
        )
    })?;

    let resolved_name = format!("{}.{}", ext.publisher_name(), name);
    unpack_vsix(
        fetcher,
        target,
        Some(&resolved_name),
        Some(version),
        "extension.vsix",
        vsix,
        vec![download_url],
        metadata,
    )
}

fn collect_marketplace_metadata(
    ext: &MarketplaceExtension,
    version_entry: &Value,
    gallery: &Gallery,
) -> BTreeMap<String, Value> {
    let doc = &ext.doc;
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "marketplace_source".to_string(),
        Value::String(gallery.source_id.to_string()),
    );
    let publisher_meta = doc.get("publisher");
    let publisher_flags = publisher_meta
        .and_then(|p| p.get("flags"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    metadata.insert(
        "publisher".to_string(),
        Value::String(ext.publisher_name().to_string()),
    );
    if let Some(display) = publisher_meta
        .and_then(|p| p.get("displayName"))
        .and_then(Value::as_str)
    {
        metadata.insert(
            "publisher_display_name".to_string(),
            Value::String(display.to_string()),
        );
    }
    metadata.insert(
        "publisher_verified".to_string(),
        Value::Bool(publisher_flags.contains("verified")),
    );
    if let Some(domain) = publisher_meta
        .and_then(|p| p.get("domain"))
        .and_then(Value::as_str)
    {
        metadata.insert(
            "publisher_domain".to_string(),
            Value::String(domain.to_string()),
        );
    }
    metadata.insert(
        "publisher_domain_verified".to_string(),
        Value::Bool(
            publisher_meta
                .and_then(|p| p.get("isDomainVerified"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
    );
    if let Some(id) = doc.get("extensionId").and_then(Value::as_str) {
        metadata.insert("extension_id".to_string(), Value::String(id.to_string()));
    }
    if let Some(display) = doc.get("displayName").and_then(Value::as_str) {
        metadata.insert(
            "display_name".to_string(),
            Value::String(display.to_string()),
        );
    }
    if let Some(first) = doc
        .get("publishedDate")
        .or_else(|| doc.get("releaseDate"))
        .and_then(Value::as_str)
    {
        metadata.insert(
            "first_published_at".to_string(),
            Value::String(first.to_string()),
        );
    }
    if let Some(updated) = version_entry.get("lastUpdated").and_then(Value::as_str) {
        metadata.insert(
            "published_at".to_string(),
            Value::String(updated.to_string()),
        );
        metadata.insert(
            "last_updated".to_string(),
            Value::String(updated.to_string()),
        );
    }
    let distinct = distinct_versions(&ext.versions);
    metadata.insert(
        "version_count".to_string(),
        Value::Number(Number::from(distinct.len() as u64)),
    );
    metadata.insert(
        "target_platform".to_string(),
        Value::String(
            version_entry
                .get("targetPlatform")
                .and_then(Value::as_str)
                .unwrap_or("universal")
                .to_string(),
        ),
    );
    metadata.insert(
        "vsix_signed".to_string(),
        Value::Bool(version_asset_url(version_entry, VSIX_SIGNATURE_ASSET_TYPE).is_some()),
    );
    metadata
}

fn record_earlier_release_meta(
    prefix: &str,
    ver: &str,
    versions: &[Value],
    gallery: &Gallery,
    publisher: &str,
    name: &str,
    metadata: &mut BTreeMap<String, Value>,
) -> bool {
    let Some(entry) = select_version(versions, Some(ver)) else {
        return false;
    };
    metadata.insert(format!("{prefix}_version"), Value::String(ver.to_string()));
    if let Some(ts) = entry.get("lastUpdated").and_then(Value::as_str) {
        metadata.insert(
            format!("{prefix}_published_at"),
            Value::String(ts.to_string()),
        );
    }
    let url = version_asset_url(entry, VSIX_ASSET_TYPE)
        .unwrap_or_else(|| vspackage_download_url(gallery, publisher, name, ver));
    metadata.insert(format!("{prefix}_download_url"), Value::String(url));
    true
}
