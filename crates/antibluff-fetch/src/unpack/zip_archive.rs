use crate::{MAX_SINGLE_FILE_BYTES, MAX_TOTAL_ARCHIVE_BYTES};
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

/// Safely unpack a `.zip` / `.whl` / `.xpi` / CRX payload into `dest_dir`.
/// Automatically supports standard unencrypted ZIPs as well as password-protected malware dataset ZIPs
/// (using `ANTIBLUFF_ZIP_PASSWORD` or defaulting to `"infected"` when encrypted).
pub fn safe_unpack_zip(data: &[u8], dest_dir: &Path) -> Result<()> {
    let zip_password = std::env::var("ANTIBLUFF_ZIP_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "infected".to_string());
    let candidates = [zip_password];
    let _ = safe_unpack_zip_with_candidates(data, dest_dir, &candidates)?;
    Ok(())
}

/// Safely unpack a `.zip` payload into `dest_dir`, trying `candidate_passwords` if any entry is encrypted.
/// Returns `(was_encrypted, matched_password)`.
pub fn safe_unpack_zip_with_candidates(
    data: &[u8],
    dest_dir: &Path,
    candidate_passwords: &[String],
) -> Result<(bool, Option<String>)> {
    fs::create_dir_all(dest_dir)?;
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader).context("Invalid ZIP payload")?;
    let mut total_bytes: u64 = 0;
    let mut was_encrypted = false;
    let mut matched_password: Option<String> = None;

    for idx in 0..archive.len() {
        let is_encrypted = {
            let raw_file = archive.by_index_raw(idx)?;
            raw_file.encrypted()
        };

        if is_encrypted {
            was_encrypted = true;
            extract_encrypted_entry(
                &mut archive,
                idx,
                dest_dir,
                candidate_passwords,
                &mut matched_password,
                &mut total_bytes,
            )?;
        } else {
            extract_plain_entry(&mut archive, idx, dest_dir, &mut total_bytes)?;
        }

        if total_bytes > MAX_TOTAL_ARCHIVE_BYTES {
            anyhow::bail!("ZIP archive exceeded maximum total uncompressed size quota (512 MB)");
        }
    }

    Ok((was_encrypted, matched_password))
}

fn prepare_output_path(out_path: PathBuf) -> PathBuf {
    if let Some(parent) = out_path.parent() {
        if parent.is_file() {
            let _ = fs::remove_file(parent);
        }
        let _ = fs::create_dir_all(parent);
    }
    if out_path.is_dir() {
        let fname = out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("entry");
        out_path.with_file_name(format!("{}.__file", fname))
    } else {
        out_path
    }
}

fn extract_encrypted_entry<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    idx: usize,
    dest_dir: &Path,
    candidate_passwords: &[String],
    matched_password: &mut Option<String>,
    total_bytes: &mut u64,
) -> Result<()> {
    // Try previously matched password first if available
    let mut order: Vec<&str> = Vec::with_capacity(candidate_passwords.len() + 1);
    if let Some(ref pw) = matched_password {
        order.push(pw.as_str());
    }
    for c in candidate_passwords {
        if matched_password.as_deref() != Some(c.as_str()) {
            order.push(c.as_str());
        }
    }

    for pw in order {
        let Ok(mut file) = archive.by_index_decrypt(idx, pw.as_bytes()) else {
            continue;
        };
        if file.is_symlink() {
            return Ok(());
        }
        let Some(enclosed) = file.enclosed_name() else {
            return Ok(());
        };
        let out_path = dest_dir.join(&enclosed);
        if file.is_dir() {
            if !out_path.is_file() {
                let _ = fs::create_dir_all(&out_path);
            }
            return Ok(());
        }
        if file.size() > MAX_SINGLE_FILE_BYTES {
            return Ok(());
        }
        let final_out_path = prepare_output_path(out_path);
        let mut limited = (&mut file).take(MAX_SINGLE_FILE_BYTES);
        let mut buf = Vec::new();
        if limited.read_to_end(&mut buf).is_ok() {
            if let Ok(mut out_file) = File::create(&final_out_path) {
                out_file.write_all(&buf)?;
                out_file.flush()?;
                *total_bytes = total_bytes.saturating_add(buf.len() as u64);
            }
            *matched_password = Some(pw.to_string());
            return Ok(());
        }
    }

    anyhow::bail!(
        "Failed to decrypt password-protected ZIP entry #{} (tried {} candidate passwords)",
        idx,
        candidate_passwords.len()
    );
}

fn extract_plain_entry<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    idx: usize,
    dest_dir: &Path,
    total_bytes: &mut u64,
) -> Result<()> {
    let mut file = archive.by_index(idx)?;
    if file.is_symlink() {
        return Ok(());
    }
    let Some(enclosed) = file.enclosed_name() else {
        return Ok(());
    };
    let out_path = dest_dir.join(&enclosed);

    if file.is_dir() {
        if !out_path.is_file() {
            let _ = fs::create_dir_all(&out_path);
        }
        return Ok(());
    }

    if file.size() > MAX_SINGLE_FILE_BYTES {
        tracing::warn!(
            "Skipping oversized ZIP entry {} ({} bytes)",
            enclosed.display(),
            file.size()
        );
        return Ok(());
    }

    let final_out_path = prepare_output_path(out_path);
    let mut limited = (&mut file).take(MAX_SINGLE_FILE_BYTES);
    if let Ok(mut out_file) = File::create(&final_out_path) {
        let copied = std::io::copy(&mut limited, &mut out_file)?;
        out_file.flush()?;
        *total_bytes = total_bytes.saturating_add(copied);
    }
    Ok(())
}
