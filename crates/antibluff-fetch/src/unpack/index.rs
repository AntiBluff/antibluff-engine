use super::sha256_bytes;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

/// Map an npm `dist.integrity` string to the extract directory produced from that tarball, once
/// a previous download has recorded it. Lets a later fetch skip the tarball GET when the extract
/// is already on disk.
pub(crate) fn find_npm_extract_by_integrity(cache_dir: &Path, integrity: &str) -> Option<PathBuf> {
    let sha = fs::read_to_string(npm_integrity_index_path(cache_dir, integrity)).ok()?;
    let sha = sha.trim();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let dir = cache_dir.join(format!("npm_{sha}"));
    dir.join(".antibluff_complete").is_file().then_some(dir)
}

pub(crate) fn remember_npm_extract(
    cache_dir: &Path,
    integrity: &str,
    archive_sha256: &str,
) -> Result<()> {
    let path = npm_integrity_index_path(cache_dir, integrity);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, archive_sha256)?;
    Ok(())
}

fn npm_integrity_index_path(cache_dir: &Path, integrity: &str) -> PathBuf {
    cache_dir
        .join("index")
        .join(format!("npm_{}", sha256_bytes(integrity.as_bytes())))
}
