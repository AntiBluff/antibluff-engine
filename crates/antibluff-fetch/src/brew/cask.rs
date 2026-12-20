use crate::{inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

pub(super) async fn fetch_brew_cask(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    cask_name: &str,
    doc: Value,
) -> Result<ExtractedArtifact> {
    let resolved_version = doc
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("latest")
        .to_string();

    let ruby_source_path = doc
        .get("ruby_source_path")
        .and_then(Value::as_str)
        .map(str::to_string);

    let key = format!("brew:cask:{}:{}", cask_name, resolved_version);
    let key_hash = sha256_bytes(key.as_bytes());
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("brew_cask_{}", key_hash));
    fs::create_dir_all(&extract_dir)?;

    let mut download_urls = Vec::new();
    let mut cask_source_fetched = false;
    if let Some(rb_path) = &ruby_source_path {
        let raw_rb_url = format!(
            "https://raw.githubusercontent.com/Homebrew/homebrew-cask/HEAD/{}",
            rb_path
        );
        if let Ok(rb_resp) = fetcher.client().get(&raw_rb_url).send().await {
            if rb_resp.status().is_success() {
                if let Ok(rb_text) = rb_resp.text().await {
                    let cask_dir = extract_dir.join("cask");
                    fs::create_dir_all(&cask_dir)?;
                    fs::write(cask_dir.join(format!("{}.rb", cask_name)), rb_text)?;
                    download_urls.push(raw_rb_url);
                    cask_source_fetched = true;
                }
            }
        }
    }

    // Save Cask JSON metadata for static inspection of preflight/postflight/pkg/launchctl
    fs::write(
        extract_dir.join("cask_metadata.json"),
        serde_json::to_string_pretty(&doc)?,
    )?;

    let mut metadata = BTreeMap::new();
    // Only the cask definition is scanned (the application it installs is not downloaded), and
    // it came from Homebrew's own repository.
    metadata.insert(
        antibluff_core::HOMEBREW_CORE_VERIFIED_KEY.to_string(),
        Value::Bool(cask_source_fetched),
    );
    if let Some(url) = doc.get("url") {
        metadata.insert("cask_download_url".to_string(), url.clone());
    }
    if let Some(artifacts) = doc.get("artifacts") {
        metadata.insert("cask_artifacts".to_string(), artifacts.clone());
    }

    let files = inventory_directory(&extract_dir)?;

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: cask_name.to_string(),
        resolved_version,
        download_urls,
        archive_sha256: key_hash,
        extract_dir,
        files,
        dependencies: vec![],
        metadata,
    })
}
