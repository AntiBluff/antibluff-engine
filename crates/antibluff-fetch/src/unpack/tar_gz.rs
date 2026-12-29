use super::sanitize_relative_path;
use crate::{MAX_SINGLE_FILE_BYTES, MAX_TOTAL_ARCHIVE_BYTES};
use anyhow::Result;
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use tar::Archive;

/// Safely unpack a `.tar.gz` / `.tgz` buffer into `dest_dir` with size quotas, entry-count ceiling, and traversal checks.
pub fn safe_unpack_tar_gz(data: &[u8], dest_dir: &Path) -> Result<()> {
    safe_unpack_tar_gz_with_limit(data, dest_dir, crate::max_archive_files())
}

/// Safely unpack a `.tar.gz` / `.tgz` buffer into `dest_dir` with an explicit entry-count ceiling (`max_files`).
pub fn safe_unpack_tar_gz_with_limit(data: &[u8], dest_dir: &Path, max_files: usize) -> Result<()> {
    fs::create_dir_all(dest_dir)?;
    let gz = GzDecoder::new(Cursor::new(data));
    let mut archive = Archive::new(gz);
    let mut total_bytes: u64 = 0;
    let mut entry_count: usize = 0;

    for entry_res in archive.entries()? {
        entry_count += 1;
        if entry_count > max_files {
            anyhow::bail!(
                "Archive exceeded maximum entry count quota ({} entries)",
                max_files
            );
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::{Builder, Header};

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(gz);
        for (name, bytes) in entries {
            let mut header = Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, *name, *bytes).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn tar_gz_within_entry_limit_unpacks_cleanly() {
        let data = build_tar_gz(&[
            ("package/index.js", b"module.exports = 42;\n"),
            ("package/package.json", b"{\"name\":\"demo\"}"),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("out");

        safe_unpack_tar_gz_with_limit(&data, &dest, 5).unwrap();
        assert!(dest.join("package/index.js").is_file());
        assert!(dest.join("package/package.json").is_file());
    }

    #[test]
    fn tar_gz_exceeding_entry_limit_is_rejected() {
        let names: Vec<String> = (0..15).map(|i| format!("pkg/empty_{i:03}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
        let data = build_tar_gz(&entries);

        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("out");
        let err = safe_unpack_tar_gz_with_limit(&data, &dest, 10).unwrap_err();

        assert!(
            err.to_string().contains("maximum entry count quota"),
            "unexpected error: {err}"
        );
        let unpacked_count = fs::read_dir(dest.join("pkg"))
            .map(|rd| rd.count())
            .unwrap_or(0);
        assert!(
            unpacked_count <= 10,
            "should stop unpacking once entry limit is reached, got {unpacked_count}"
        );
    }
}
