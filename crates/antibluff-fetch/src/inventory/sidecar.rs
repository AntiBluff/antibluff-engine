//! On-disk inventory sidecar cache (`.antibluff_inventory.json`).

use super::{followed_file_metadata, normalized_rel_path};
use antibluff_core::{ArtifactFile, FileKind};
use anyhow::Result;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

pub(super) const INVENTORY_SIDECAR: &str = ".antibluff_inventory.json";

pub(super) fn is_inventory_meta(name: &OsStr) -> bool {
    name == ".antibluff_complete" || name == INVENTORY_SIDECAR
}

#[derive(serde::Serialize, serde::Deserialize)]
struct InventorySidecarFile {
    relative_path: String,
    size_bytes: u64,
    mtime_secs: u64,
    #[serde(default)]
    mtime_nanos: u32,
    sha256: String,
    kind: FileKind,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct InventorySidecar {
    files: Vec<InventorySidecarFile>,
}

fn file_mtime(meta: &fs::Metadata) -> (u64, u32) {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0))
}

pub(super) fn load_inventory_sidecar(root_dir: &Path) -> Option<Vec<ArtifactFile>> {
    let raw = fs::read(root_dir.join(INVENTORY_SIDECAR)).ok()?;
    let side: InventorySidecar = serde_json::from_slice(&raw).ok()?;
    let mut live: BTreeMap<String, (u64, u64, u32)> = BTreeMap::new();
    for entry in WalkDir::new(root_dir).into_iter().filter_map(Result::ok) {
        if is_inventory_meta(entry.file_name()) {
            continue;
        }
        // Same enumeration rule as the hashing walk, and the same *followed* metadata:
        // a symlinked file's size and mtime are its target's, or the sidecar would never
        // validate for symlinked installs and every walk would rehash.
        let Some(meta) = followed_file_metadata(&entry) else {
            continue;
        };
        let rel = normalized_rel_path(entry.path(), root_dir);
        let (secs, nanos) = file_mtime(&meta);
        live.insert(rel, (meta.len(), secs, nanos));
    }
    if live.len() != side.files.len() {
        return None;
    }
    let mut files = Vec::with_capacity(side.files.len());
    for item in side.files {
        if item.relative_path.contains("..") || item.relative_path.starts_with('/') {
            return None;
        }
        let &(size, mtime, nanos) = live.get(&item.relative_path)?;
        if size != item.size_bytes || mtime != item.mtime_secs || nanos != item.mtime_nanos {
            return None;
        }
        files.push(ArtifactFile {
            absolute_path: root_dir.join(&item.relative_path),
            relative_path: item.relative_path,
            size_bytes: item.size_bytes,
            sha256: item.sha256,
            kind: item.kind,
        });
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Some(files)
}

pub(super) fn write_inventory_sidecar(root_dir: &Path, files: &[ArtifactFile]) -> Result<()> {
    let mut side_files = Vec::with_capacity(files.len());
    for file in files {
        let (mtime_secs, mtime_nanos) = fs::metadata(&file.absolute_path)
            .map(|meta| file_mtime(&meta))
            .unwrap_or((0, 0));
        side_files.push(InventorySidecarFile {
            relative_path: file.relative_path.clone(),
            size_bytes: file.size_bytes,
            mtime_secs,
            mtime_nanos,
            sha256: file.sha256.clone(),
            kind: file.kind,
        });
    }
    let body = serde_json::to_vec(&InventorySidecar { files: side_files })?;
    fs::write(root_dir.join(INVENTORY_SIDECAR), body)?;
    Ok(())
}
