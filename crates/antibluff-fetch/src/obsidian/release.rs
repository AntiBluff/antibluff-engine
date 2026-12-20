//! Downloading, unpacking, and manifest resolution for Obsidian GitHub releases.

use crate::{
    github, inventory_directory, safe_unpack_tar_gz, safe_unpack_zip, sha256_bytes, ArtifactFetcher,
};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Core plugin files Obsidian downloads from a release.
const RELEASE_FILES: [&str; 3] = ["manifest.json", "main.js", "styles.css"];

enum ReleaseArchive {
    Zip(Vec<u8>),
    Tar(Vec<u8>),
}

pub(super) fn parse_release(doc: &Value) -> Option<github::Release> {
    Some(github::Release {
        tag: doc.get("tag_name")?.as_str()?.to_string(),
        published_at: doc
            .get("published_at")
            .and_then(|p| p.as_str())
            .map(str::to_string),
        prerelease: doc
            .get("prerelease")
            .and_then(|p| p.as_bool())
            .unwrap_or(false),
        tarball_url: doc
            .get("tarball_url")
            .and_then(|t| t.as_str())
            .map(str::to_string),
        assets: doc
            .get("assets")?
            .as_array()?
            .iter()
            .filter_map(|a| {
                Some((
                    a.get("name")?.as_str()?.to_string(),
                    a.get("browser_download_url")?.as_str()?.to_string(),
                ))
            })
            .collect(),
    })
}

pub(super) fn release_api_url(owner: &str, repo: &str, tag: &str) -> String {
    format!(
        "https://api.github.com/repos/{}/{}/releases/tags/{}",
        owner, repo, tag
    )
}

pub(super) async fn download_and_extract_release(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    plugin_id: &str,
    version: &str,
    release: &github::Release,
    mut metadata: BTreeMap<String, Value>,
) -> Result<ExtractedArtifact> {
    let mut download_urls = Vec::new();
    let mut hasher_input: Vec<u8> = Vec::new();
    let mut loose_files: Vec<(&str, Vec<u8>)> = Vec::new();

    // Preferred: the three loose assets Obsidian itself downloads.
    for name in RELEASE_FILES {
        if let Some((_, url)) = release.assets.iter().find(|(n, _)| n == name) {
            let bytes = github::download_bytes(fetcher, url).await?;
            hasher_input.extend_from_slice(name.as_bytes());
            hasher_input.extend_from_slice(&bytes);
            download_urls.push(url.clone());
            loose_files.push((name, bytes));
        }
    }
    let has_main = loose_files.iter().any(|(n, _)| *n == "main.js");

    // Fallback: a zip asset, then the source tarball.
    let mut archive: Option<ReleaseArchive> = None;
    if !has_main {
        if let Some((_, url)) = release
            .assets
            .iter()
            .find(|(n, _)| n.to_ascii_lowercase().ends_with(".zip"))
        {
            let bytes = github::download_bytes(fetcher, url).await?;
            hasher_input.extend_from_slice(&bytes);
            download_urls.push(url.clone());
            archive = Some(ReleaseArchive::Zip(bytes));
        } else if let Some(url) = &release.tarball_url {
            let bytes = github::download_bytes(fetcher, url).await?;
            hasher_input.extend_from_slice(&bytes);
            download_urls.push(url.clone());
            archive = Some(ReleaseArchive::Tar(bytes));
        } else {
            anyhow::bail!(
                "Release {} of Obsidian plugin {} has no main.js, zip, or tarball asset",
                release.tag,
                plugin_id
            );
        }
    }

    let archive_sha256 = sha256_bytes(&hasher_input);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("obsidian_{}", archive_sha256));
    let complete_marker = extract_dir.join(".antibluff_complete");

    if !complete_marker.exists() || fetcher.config().force_refresh {
        if extract_dir.exists() {
            let _ = fs::remove_dir_all(&extract_dir);
        }
        fs::create_dir_all(&extract_dir)?;
        for (name, bytes) in &loose_files {
            fs::write(extract_dir.join(name), bytes)?;
        }
        if let Some(arch) = &archive {
            match arch {
                ReleaseArchive::Zip(bytes) => safe_unpack_zip(bytes, &extract_dir)?,
                ReleaseArchive::Tar(bytes) => safe_unpack_tar_gz(bytes, &extract_dir)?,
            }
            hoist_single_root_dir(&extract_dir)?;
        }
        let _ = fs::write(&complete_marker, b"ok");
    }

    let (resolved_name, resolved_version) =
        apply_manifest_metadata(&extract_dir, plugin_id, version, &mut metadata);

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        anyhow::bail!(
            "Obsidian plugin {}@{} unpacked to zero files",
            plugin_id,
            version
        );
    }

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name,
        resolved_version,
        download_urls,
        archive_sha256,
        extract_dir,
        files,
        dependencies: vec![],
        metadata,
    })
}

/// Resolve name/version from the shipped manifest when available and record it in `metadata`.
fn apply_manifest_metadata(
    extract_dir: &Path,
    plugin_id: &str,
    version: &str,
    metadata: &mut BTreeMap<String, Value>,
) -> (String, String) {
    let mut resolved_name = plugin_id.to_string();
    let mut resolved_version = version.to_string();
    let manifest_path = extract_dir.join("manifest.json");
    let Ok(txt) = fs::read_to_string(&manifest_path) else {
        return (resolved_name, resolved_version);
    };
    let Ok(doc) = serde_json::from_str::<Value>(&txt) else {
        return (resolved_name, resolved_version);
    };
    if let Some(id) = doc.get("id").and_then(|v| v.as_str()) {
        if !id.trim().is_empty() {
            resolved_name = id.trim().to_string();
        }
        if id.trim() != plugin_id {
            metadata.insert(
                "registry_id_mismatch".to_string(),
                json!({ "registry_id": plugin_id, "manifest_id": id }),
            );
        }
    }
    if let Some(v) = doc.get("version").and_then(|v| v.as_str()) {
        resolved_version = v.trim().to_string();
    }
    metadata.insert("manifest".to_string(), doc);
    (resolved_name, resolved_version)
}

/// If an archive unpacked to a single top-level directory, move its contents up so
/// `manifest.json` / `main.js` sit at the extract root like a real `.obsidian/plugins/<id>/`.
fn hoist_single_root_dir(dir: &Path) -> Result<()> {
    let entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter(|e| e.file_name() != ".antibluff_complete")
        .collect();
    if entries.len() != 1 || !entries[0].path().is_dir() {
        return Ok(());
    }
    let inner = entries[0].path();
    if inner.join("manifest.json").is_file() || inner.join("main.js").is_file() {
        for entry in fs::read_dir(&inner)?.filter_map(Result::ok) {
            fs::rename(entry.path(), dir.join(entry.file_name()))?;
        }
        let _ = fs::remove_dir_all(&inner);
    }
    Ok(())
}
