use crate::{
    discover_dependencies, extension, infer_package_name_and_version, inventory_directory,
    safe_unpack_tar_gz, safe_unpack_zip, sha256_bytes, unpack_nested_archives, ArtifactFetcher,
};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub(crate) fn fetch_local(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    local_path: &Path,
) -> Result<ExtractedArtifact> {
    if !local_path.exists() {
        anyhow::bail!("Local path does not exist: {}", local_path.display());
    }

    if local_path.is_dir() {
        let dir_hash = sha256_bytes(local_path.to_string_lossy().as_bytes());
        let files = inventory_directory(local_path)?;
        let dependencies = discover_dependencies(local_path, target.ecosystem);
        let (resolved_name, resolved_version) =
            infer_package_name_and_version(&files, &target.name, target.version.as_deref());
        return Ok(ExtractedArtifact {
            target: target.clone(),
            resolved_name,
            resolved_version,
            download_urls: vec![],
            archive_sha256: dir_hash,
            extract_dir: local_path.to_path_buf(),
            files,
            dependencies,
            metadata: BTreeMap::new(),
        });
    }

    // Single file: could be .crx, .xpi, .whl, .tgz, .tar.gz, .zip, or a raw binary/source file
    let data = fs::read(local_path)?;
    let sha256 = sha256_bytes(&data);
    let extract_dir = fetcher.config().cache_dir.join(&sha256);
    if extract_dir.exists() && fetcher.config().force_refresh {
        let _ = fs::remove_dir_all(&extract_dir);
    }
    fs::create_dir_all(&extract_dir)?;

    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let lower = file_name.to_ascii_lowercase();

    let mut metadata = BTreeMap::new();
    if lower.ends_with(".crx") || data.starts_with(b"Cr24") {
        let (zip_slice, crx_meta) = extension::strip_crx_header(&data)?;
        metadata.insert("crx_header".to_string(), crx_meta);
        safe_unpack_zip(zip_slice, &extract_dir)?;
    } else if lower.ends_with(".xpi")
        || lower.ends_with(".whl")
        || lower.ends_with(".zip")
        || data.starts_with(b"PK\x03\x04")
    {
        safe_unpack_zip(&data, &extract_dir)?;
    } else if lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
        || (data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b)
    {
        safe_unpack_tar_gz(&data, &extract_dir)?;
    } else {
        fs::write(extract_dir.join(file_name), &data)?;
    }

    // Unpack up to 2 levels of nested archives (e.g. malware datasets where an outer zip wraps an inner zip/tar.gz/whl,
    // or a package embeds a password-protected inner zip whose password is stored in setup.py/index.js)
    let nested_anomalies = unpack_nested_archives(&extract_dir, 2)?;
    if !nested_anomalies.is_empty() {
        metadata.insert(
            "nested_archive_anomalies".to_string(),
            serde_json::json!(nested_anomalies),
        );
    }

    let files = inventory_directory(&extract_dir)?;
    let dependencies = discover_dependencies(&extract_dir, target.ecosystem);
    let (inferred_name, inferred_version) =
        infer_package_name_and_version(&files, file_name, target.version.as_deref());
    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: inferred_name,
        resolved_version: inferred_version,
        download_urls: vec![],
        archive_sha256: sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}
