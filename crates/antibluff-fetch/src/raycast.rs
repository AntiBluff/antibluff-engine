//! Raycast extensions.
//!
//! Official Raycast Store extensions live under `extensions/<name>/` in the `raycast/extensions`
//! monorepo on GitHub; third-party / private extensions are hosted as standalone GitHub
//! repositories (`owner/repo[@ref]`). Because `raycast/extensions` is a large monorepo, store
//! extensions are fetched selectively via the GitHub Contents API rather than downloading the
//! entire repository archive.

use crate::{discover_dependencies, github, inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{ArtifactFile, Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const RAYCAST_MONOREPO_OWNER: &str = "raycast";
const RAYCAST_MONOREPO_REPO: &str = "extensions";
const MAX_STORE_FILES: usize = 250;
const MAX_STORE_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
enum RaycastTarget {
    StoreExtension(String),
    Repo { owner: String, repo: String },
}

fn classify(name: &str) -> Result<RaycastTarget> {
    let n = name.trim().trim_matches('/');
    if n.is_empty() {
        bail!("Raycast extension target name is empty");
    }
    if let Some(ext) = n.strip_prefix("extensions/") {
        let ext = ext.trim_matches('/');
        if !ext.is_empty() && !ext.contains('/') {
            return Ok(RaycastTarget::StoreExtension(ext.to_string()));
        }
    }
    if n.contains('/') || n.contains("github.com") {
        let (owner, repo) = github::parse_owner_repo(n)
            .with_context(|| format!("Invalid Raycast extension repository '{}'", n))?;
        return Ok(RaycastTarget::Repo { owner, repo });
    }
    Ok(RaycastTarget::StoreExtension(n.to_string()))
}

pub async fn fetch_raycast(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    match classify(&target.name)? {
        RaycastTarget::StoreExtension(name) => fetch_store_extension(fetcher, target, &name).await,
        RaycastTarget::Repo { owner, repo } => {
            fetch_repo_extension(fetcher, target, &owner, &repo).await
        }
    }
}

async fn fetch_store_extension(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    name: &str,
) -> Result<ExtractedArtifact> {
    let reference = match target.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => {
            github::default_branch_head(fetcher, RAYCAST_MONOREPO_OWNER, RAYCAST_MONOREPO_REPO)
                .await?
                .1
        }
    };

    let key = format!("raycast:store:{}:{}", name, reference);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("raycast_{}", sha256_bytes(key.as_bytes())));
    let marker = extract_dir.join(".antibluff_complete");
    let mut download_urls = Vec::new();
    let api_root = format!(
        "https://api.github.com/repos/{}/{}/contents/extensions/{}?ref={}",
        RAYCAST_MONOREPO_OWNER, RAYCAST_MONOREPO_REPO, name, reference
    );
    download_urls.push(api_root);

    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        let mut count = 0usize;
        download_github_dir(
            fetcher,
            RAYCAST_MONOREPO_OWNER,
            RAYCAST_MONOREPO_REPO,
            &reference,
            &format!("extensions/{}", name),
            &extract_dir,
            0,
            &mut count,
        )
        .await
        .with_context(|| {
            format!(
                "Raycast extension '{}' not found in {}/{}@{}",
                name, RAYCAST_MONOREPO_OWNER, RAYCAST_MONOREPO_REPO, reference
            )
        })?;
        let _ = fs::write(&marker, b"ok");
    }

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        bail!("Raycast extension '{}' contained no files", name);
    }
    let archive_sha256 = content_hash(&files);
    let mut metadata = BTreeMap::new();
    metadata.insert("is_store_extension".to_string(), Value::Bool(true));
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!(
            "{}/{}",
            RAYCAST_MONOREPO_OWNER, RAYCAST_MONOREPO_REPO
        )),
    );
    metadata.insert("git_ref".to_string(), Value::String(reference.clone()));
    metadata.insert(
        "source_path".to_string(),
        Value::String(format!("extensions/{}", name)),
    );
    populate_raycast_metadata(&extract_dir, &mut metadata);

    let dependencies = discover_dependencies(&extract_dir, Ecosystem::RaycastExtension);

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: name.to_string(),
        resolved_version: short_ref(&reference),
        download_urls,
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

#[allow(clippy::too_many_arguments)]
fn download_github_dir<'a>(
    fetcher: &'a ArtifactFetcher,
    owner: &'a str,
    repo: &'a str,
    reference: &'a str,
    repo_subpath: &'a str,
    dest_dir: &'a Path,
    depth: usize,
    file_count: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_STORE_DEPTH || *file_count >= MAX_STORE_FILES {
            return Ok(());
        }
        let api_path = format!(
            "repos/{}/{}/contents/{}?ref={}",
            owner,
            repo,
            repo_subpath.trim_start_matches('/'),
            reference
        );
        let listing = github::api_get(fetcher, &api_path).await?;
        let entries = listing
            .as_array()
            .context("Expected directory listing from GitHub Contents API")?;

        for entry in entries {
            if *file_count >= MAX_STORE_FILES {
                break;
            }
            let Some(kind) = entry.get("type").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
                continue;
            }
            match kind {
                "file" => {
                    let Some(dl_url) = entry.get("download_url").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let bytes = github::download_bytes(fetcher, dl_url).await?;
                    fs::write(dest_dir.join(name), &bytes)?;
                    *file_count += 1;
                }
                "dir" => {
                    let sub_dest = dest_dir.join(name);
                    fs::create_dir_all(&sub_dest)?;
                    let sub_repo = format!("{}/{}", repo_subpath.trim_end_matches('/'), name);
                    download_github_dir(
                        fetcher,
                        owner,
                        repo,
                        reference,
                        &sub_repo,
                        &sub_dest,
                        depth + 1,
                        file_count,
                    )
                    .await?;
                }
                _ => {}
            }
        }
        Ok(())
    })
}

async fn fetch_repo_extension(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    owner: &str,
    repo: &str,
) -> Result<ExtractedArtifact> {
    let mut metadata = BTreeMap::new();
    let releases = github::list_releases(fetcher, owner, repo)
        .await
        .unwrap_or_default();
    let (reference, version_label) = match target.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => {
            let tag = github::select_release(&releases, Some(v))
                .map(|r| r.tag.clone())
                .unwrap_or_else(|| v.to_string());
            (tag.clone(), tag)
        }
        _ => {
            if let Some(rel) = github::select_release(&releases, None) {
                if let Some(prev) = github::previous_release(&releases, rel) {
                    metadata.insert(
                        "previous_version".to_string(),
                        Value::String(prev.tag.clone()),
                    );
                }
                if let Some(ts) = &rel.published_at {
                    metadata.insert("published_at".to_string(), Value::String(ts.clone()));
                }
                (rel.tag.clone(), rel.tag.clone())
            } else {
                let (branch, sha) = github::default_branch_head(fetcher, owner, repo).await?;
                metadata.insert("default_branch".to_string(), Value::String(branch));
                let short = short_ref(&sha);
                (sha, short)
            }
        }
    };

    let key = format!("raycast:repo:{}/{}:{}", owner, repo, reference);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("raycast_{}", sha256_bytes(key.as_bytes())));
    let marker = extract_dir.join(".antibluff_complete");
    let url = github::codeload_tarball_url(owner, repo, &reference);
    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        github::fetch_repo_tree(fetcher, owner, repo, &reference, &extract_dir).await?;
        let _ = fs::write(&marker, b"ok");
    }

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        bail!(
            "Raycast extension repository {}/{}@{} unpacked to zero files",
            owner,
            repo,
            reference
        );
    }
    let archive_sha256 = content_hash(&files);
    metadata.insert("is_store_extension".to_string(), Value::Bool(false));
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!("{}/{}", owner, repo)),
    );
    metadata.insert("git_ref".to_string(), Value::String(reference));
    populate_raycast_metadata(&extract_dir, &mut metadata);

    let dependencies = discover_dependencies(&extract_dir, Ecosystem::RaycastExtension);

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: format!("{}/{}", owner, repo),
        resolved_version: version_label,
        download_urls: vec![url],
        archive_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

fn populate_raycast_metadata(extract_dir: &Path, metadata: &mut BTreeMap<String, Value>) {
    let Ok(text) = fs::read_to_string(extract_dir.join("package.json")) else {
        return;
    };
    let Ok(pkg) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    if let Some(author) = pkg.get("author").and_then(|v| v.as_str()) {
        metadata.insert(
            "raycast_author".to_string(),
            Value::String(author.to_string()),
        );
    }
    if let Some(title) = pkg.get("title").and_then(|v| v.as_str()) {
        metadata.insert(
            "raycast_title".to_string(),
            Value::String(title.to_string()),
        );
    }
    if let Some(cmds) = pkg.get("commands").and_then(|v| v.as_array()) {
        metadata.insert(
            "raycast_commands_count".to_string(),
            Value::Number(serde_json::Number::from(cmds.len() as u64)),
        );
    }
    if let Some(tools) = pkg.get("tools").and_then(|v| v.as_array()) {
        metadata.insert(
            "raycast_tools_count".to_string(),
            Value::Number(serde_json::Number::from(tools.len() as u64)),
        );
    }
}

fn short_ref(reference: &str) -> String {
    if reference.len() == 40 && reference.chars().all(|c| c.is_ascii_hexdigit()) {
        reference[..12].to_string()
    } else {
        reference.to_string()
    }
}

fn content_hash(files: &[ArtifactFile]) -> String {
    let mut buf = Vec::new();
    for f in files {
        buf.extend_from_slice(f.relative_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(f.sha256.as_bytes());
        buf.push(0);
    }
    sha256_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_raycast_targets() {
        assert_eq!(
            classify("linear").unwrap(),
            RaycastTarget::StoreExtension("linear".into())
        );
        assert_eq!(
            classify("extensions/brew").unwrap(),
            RaycastTarget::StoreExtension("brew".into())
        );
        assert_eq!(
            classify("acme/my-raycast-ext").unwrap(),
            RaycastTarget::Repo {
                owner: "acme".into(),
                repo: "my-raycast-ext".into(),
            }
        );
    }
}
