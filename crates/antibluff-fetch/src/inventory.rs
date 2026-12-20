//! Artifact inventory: extraction hashing, the inventory sidecar cache, and dependency
//! discovery from manifests.

mod deps;
mod sidecar;

pub use deps::discover_dependencies;

use crate::{classify_file_kind, sha256_bytes, MAX_SINGLE_FILE_BYTES};
use antibluff_core::ArtifactFile;
use anyhow::Result;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

use sidecar::{is_inventory_meta, load_inventory_sidecar, write_inventory_sidecar};

/// Walk `root_dir` and build a deterministic inventory of all extracted files.
///
/// When the directory is a finished extract (it contains `.antibluff_complete`), the inventory is
/// reused from `.antibluff_inventory.json` as long as every file's size and mtime still match.
/// A mismatch rehashes. The sidecar is never itself part of the inventory.
pub fn inventory_directory(root_dir: &Path) -> Result<Vec<ArtifactFile>> {
    let finished = root_dir.join(".antibluff_complete").is_file();
    if finished {
        if let Some(cached) = load_inventory_sidecar(root_dir) {
            return Ok(cached);
        }
    }
    let files = inventory_directory_hashing(root_dir)?;
    if finished {
        let _ = write_inventory_sidecar(root_dir, &files);
    }
    Ok(files)
}

/// What a walk entry contributes to an on-disk inventory: its metadata, read **through
/// file symlinks**. Homebrew-style installs symlink every file of a package into
/// `node_modules` while the real bytes live in the Cellar, and refusing to read through
/// them made those installs scan as "zero deliverable files" (the `corepack` shape).
/// Only *file* links are followed, and only when the target is a regular file:
/// directory symlinks stay unfollowed so a crafted link to `/` cannot balloon the walk
/// across the disk, and a dangling link or one pointing at a fifo/device is skipped
/// exactly like an unreadable file. Archive extracts cannot plant symlinks at all —
/// `safe_unpack_tar_gz`/`safe_unpack_zip` refuse link entries — so this only ever
/// follows links the machine's own package manager laid down.
pub(super) fn followed_file_metadata(entry: &walkdir::DirEntry) -> Option<fs::Metadata> {
    if !entry.file_type().is_symlink() {
        if !entry.file_type().is_file() {
            return None;
        }
        return fs::metadata(entry.path()).ok();
    }
    let meta = fs::metadata(entry.path()).ok()?;
    meta.is_file().then_some(meta)
}

pub(super) fn normalized_rel_path(path: &Path, root_dir: &Path) -> String {
    path.strip_prefix(root_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn inventory_directory_hashing(root_dir: &Path) -> Result<Vec<ArtifactFile>> {
    let mut files = Vec::new();

    for entry in WalkDir::new(root_dir).into_iter().filter_map(Result::ok) {
        if is_inventory_meta(entry.file_name()) {
            continue;
        }
        // File symlinks are read through (the Homebrew layout); directory symlinks and
        // dangling links are skipped — `followed_file_metadata` owns that rule.
        let Some(meta) = followed_file_metadata(&entry) else {
            continue;
        };
        let abs_path = entry.path().to_path_buf();
        let size_bytes = meta.len();
        if size_bytes > MAX_SINGLE_FILE_BYTES {
            continue;
        }

        let Ok(data) = fs::read(&abs_path) else {
            continue;
        };
        let sha256 = sha256_bytes(&data);
        let header_slice = &data[..data.len().min(512)];
        let kind = classify_file_kind(&abs_path, header_slice);
        let relative_path = normalized_rel_path(&abs_path, root_dir);

        files.push(ArtifactFile {
            relative_path,
            absolute_path: abs_path,
            size_bytes,
            sha256,
            kind,
        });
    }

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(files)
}
