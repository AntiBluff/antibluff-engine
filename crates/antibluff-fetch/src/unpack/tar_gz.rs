use super::sanitize_relative_path;
use crate::{MAX_SINGLE_FILE_BYTES, MAX_TOTAL_ARCHIVE_BYTES};
use anyhow::Result;
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use tar::Archive;

/// Safely unpack a `.tar.gz` / `.tgz` buffer into `dest_dir` with size quotas and traversal checks.
pub fn safe_unpack_tar_gz(data: &[u8], dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)?;
    let gz = GzDecoder::new(Cursor::new(data));
    let mut archive = Archive::new(gz);
    let mut total_bytes: u64 = 0;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        // Skip symlinks, hardlinks, device nodes
        if entry_type.is_symlink()
            || entry_type.is_hard_link()
            || entry_type.is_block_special()
            || entry_type.is_character_special()
            || entry_type.is_fifo()
        {
            continue;
        }

        let raw_path = entry.path()?.into_owned();
        let Some(rel_path) = sanitize_relative_path(&raw_path) else {
            continue;
        };

        let out_path = dest_dir.join(&rel_path);
        if entry_type.is_dir() {
            fs::create_dir_all(&out_path)?;
            continue;
        }

        if !entry_type.is_file() {
            continue;
        }

        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > MAX_SINGLE_FILE_BYTES {
            tracing::warn!(
                "Skipping oversized archive entry {} ({} bytes)",
                rel_path.display(),
                declared_size
            );
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut limited = (&mut entry).take(MAX_SINGLE_FILE_BYTES);
        let mut out_file = File::create(&out_path)?;
        let copied = std::io::copy(&mut limited, &mut out_file)?;
        out_file.flush()?;

        total_bytes = total_bytes.saturating_add(copied);
        if total_bytes > MAX_TOTAL_ARCHIVE_BYTES {
            anyhow::bail!("Archive exceeded maximum total uncompressed size quota (512 MB)");
        }
    }

    Ok(())
}
