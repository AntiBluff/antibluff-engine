//! Built-in Oh My Zsh plugins and themes from `ohmyzsh/ohmyzsh`.

use super::{content_hash, short_ref};
use crate::{github, inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const OMZ_OWNER: &str = "ohmyzsh";
const OMZ_REPO: &str = "ohmyzsh";

/// Download (once per upstream commit) the whole `ohmyzsh/ohmyzsh` tree, then copy just the
/// requested plugin directory or theme file into its own extract directory.
pub(super) async fn fetch_builtin(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    name: &str,
    is_theme: bool,
) -> Result<ExtractedArtifact> {
    let reference = match target.version.as_deref() {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => {
            github::default_branch_head(fetcher, OMZ_OWNER, OMZ_REPO)
                .await?
                .1
        }
    };
    let core_dir = fetcher
        .config()
        .cache_dir
        .join(format!("omz_core_{}", sha256_bytes(reference.as_bytes())));
    let core_marker = core_dir.join(".antibluff_complete");
    let mut download_urls = Vec::new();
    if !core_marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&core_dir);
        fs::create_dir_all(&core_dir)?;
        let (url, _) =
            github::fetch_repo_tree(fetcher, OMZ_OWNER, OMZ_REPO, &reference, &core_dir).await?;
        download_urls.push(url);
        let _ = fs::write(&core_marker, b"ok");
    } else {
        download_urls.push(github::codeload_tarball_url(
            OMZ_OWNER, OMZ_REPO, &reference,
        ));
    }

    let (src, kind_label) = if is_theme {
        (
            core_dir.join("themes").join(format!("{}.zsh-theme", name)),
            "theme",
        )
    } else {
        (core_dir.join("plugins").join(name), "plugin")
    };
    if !src.exists() {
        anyhow::bail!(
            "Oh My Zsh {} '{}' does not exist in ohmyzsh/ohmyzsh@{}",
            kind_label,
            name,
            reference
        );
    }

    let key = format!("omz:builtin:{}:{}:{}", kind_label, name, reference);
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("omz_{}", sha256_bytes(key.as_bytes())));
    let marker = extract_dir.join(".antibluff_complete");
    if !marker.exists() || fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
        fs::create_dir_all(&extract_dir)?;
        if is_theme {
            fs::copy(&src, extract_dir.join(format!("{}.zsh-theme", name)))?;
        } else {
            copy_dir_recursive(&src, &extract_dir)?;
        }
        let _ = fs::write(&marker, b"ok");
    }

    let files = inventory_directory(&extract_dir)?;
    if files.is_empty() {
        anyhow::bail!("Oh My Zsh {} '{}' contained no files", kind_label, name);
    }
    let archive_sha256 = content_hash(&files);
    let resolved_version = short_ref(&reference);

    let mut metadata = BTreeMap::new();
    metadata.insert("is_builtin".to_string(), Value::Bool(true));
    metadata.insert("is_theme".to_string(), Value::Bool(is_theme));
    metadata.insert(
        "source_repo".to_string(),
        Value::String(format!("{}/{}", OMZ_OWNER, OMZ_REPO)),
    );
    metadata.insert("git_ref".to_string(), Value::String(reference));
    metadata.insert(
        "source_path".to_string(),
        Value::String(if is_theme {
            format!("themes/{}.zsh-theme", name)
        } else {
            format!("plugins/{}", name)
        }),
    );

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: if is_theme {
            format!("theme/{}", name)
        } else {
            name.to_string()
        },
        resolved_version,
        download_urls,
        archive_sha256,
        extract_dir,
        files,
        dependencies: vec![],
        metadata,
    })
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)?.filter_map(Result::ok) {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        if ty.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}
