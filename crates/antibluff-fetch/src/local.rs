use crate::{
    discover_dependencies, extension, infer_package_name_and_version, inventory_directory,
    safe_unpack_tar_gz, safe_unpack_zip, sha256_bytes, unpack_nested_archives, ArtifactFetcher,
};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const COMPLETE_MARKER: &str = ".antibluff_complete";

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct LocalExtractMeta {
    #[serde(default)]
    nested_archive_anomalies: Vec<String>,
}

fn read_local_extract_meta(marker: &Path) -> LocalExtractMeta {
    fs::read(marker)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn write_local_extract_meta(marker: &Path, meta: &LocalExtractMeta) -> Result<()> {
    let body = serde_json::to_vec(meta)?;
    fs::write(marker, body)?;
    Ok(())
}

struct LocalPayload<'a> {
    data: &'a [u8],
    file_name: &'a str,
    lower: &'a str,
    crx_zip_slice: Option<&'a [u8]>,
}

fn unpack_local_payload(payload: &LocalPayload<'_>, dest_dir: &Path) -> Result<Vec<String>> {
    if let Some(zip_slice) = payload.crx_zip_slice {
        safe_unpack_zip(zip_slice, dest_dir)?;
    } else if payload.lower.ends_with(".xpi")
        || payload.lower.ends_with(".whl")
        || payload.lower.ends_with(".zip")
        || payload.data.starts_with(b"PK\x03\x04")
    {
        safe_unpack_zip(payload.data, dest_dir)?;
    } else if payload.lower.ends_with(".tgz")
        || payload.lower.ends_with(".tar.gz")
        || (payload.data.len() >= 2 && payload.data[0] == 0x1f && payload.data[1] == 0x8b)
    {
        safe_unpack_tar_gz(payload.data, dest_dir)?;
    } else {
        fs::write(dest_dir.join(payload.file_name), payload.data)?;
    }

    // Unpack up to 2 levels of nested archives (e.g. malware datasets where an outer zip wraps an inner zip/tar.gz/whl,
    // or a package embeds a password-protected inner zip whose password is stored in setup.py/index.js)
    unpack_nested_archives(dest_dir, 2)
}

fn stage_and_commit_local_extract(
    cache_dir: &Path,
    extract_dir: &Path,
    complete_marker: &Path,
    sha256: &str,
    payload: &LocalPayload<'_>,
    force_refresh: bool,
) -> Result<LocalExtractMeta> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_dir = cache_dir.join(format!(
        ".tmp_local_{}_{}_{}",
        sha256,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir)?;

    let unpack_res = unpack_local_payload(payload, &staging_dir);
    let nested_archive_anomalies = match unpack_res {
        Ok(anomalies) => anomalies,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    let meta = LocalExtractMeta {
        nested_archive_anomalies,
    };
    if let Err(err) = write_local_extract_meta(&staging_dir.join(COMPLETE_MARKER), &meta) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    // Avoid deleting a completed extraction if a concurrent worker finished first.
    if complete_marker.is_file() && !force_refresh {
        let _ = fs::remove_dir_all(&staging_dir);
        return Ok(read_local_extract_meta(complete_marker));
    }
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(extract_dir);
    }
    if fs::rename(&staging_dir, extract_dir).is_err() {
        let _ = fs::remove_dir_all(&staging_dir);
        if !complete_marker.is_file() {
            fs::create_dir_all(extract_dir)?;
            let fallback_anomalies = unpack_local_payload(payload, extract_dir)?;
            let fallback_meta = LocalExtractMeta {
                nested_archive_anomalies: fallback_anomalies,
            };
            write_local_extract_meta(complete_marker, &fallback_meta)?;
            return Ok(fallback_meta);
        }
        return Ok(read_local_extract_meta(complete_marker));
    }

    Ok(meta)
}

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
    let complete_marker = extract_dir.join(COMPLETE_MARKER);

    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let lower = file_name.to_ascii_lowercase();

    let mut metadata = BTreeMap::new();
    let crx_zip_slice = if lower.ends_with(".crx") || data.starts_with(b"Cr24") {
        let (zip_slice, crx_meta) = extension::strip_crx_header(&data)?;
        metadata.insert("crx_header".to_string(), crx_meta);
        Some(zip_slice)
    } else {
        None
    };

    let extract_meta = if complete_marker.is_file() && !fetcher.config().force_refresh {
        tracing::debug!(
            "Reusing cached local extract for {} ({})",
            file_name,
            sha256
        );
        read_local_extract_meta(&complete_marker)
    } else {
        let payload = LocalPayload {
            data: &data,
            file_name,
            lower: &lower,
            crx_zip_slice,
        };
        stage_and_commit_local_extract(
            &fetcher.config().cache_dir,
            &extract_dir,
            &complete_marker,
            &sha256,
            &payload,
            fetcher.config().force_refresh,
        )?
    };

    if !extract_meta.nested_archive_anomalies.is_empty() {
        metadata.insert(
            "nested_archive_anomalies".to_string(),
            serde_json::json!(extract_meta.nested_archive_anomalies),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FetchConfig;
    use antibluff_core::Ecosystem;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::{Cursor, Write};
    use tar::{Builder, Header};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            for (name, bytes) in entries {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(bytes).unwrap();
            }
            writer.finish().unwrap();
        }
        buf.into_inner()
    }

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

    fn make_fetcher(cache_dir: &Path, force_refresh: bool) -> ArtifactFetcher {
        ArtifactFetcher::new(FetchConfig {
            cache_dir: cache_dir.to_path_buf(),
            force_refresh,
            ..FetchConfig::default()
        })
        .unwrap()
    }

    fn local_target(path: &Path) -> TargetSpec {
        let name = path.to_string_lossy().to_string();
        TargetSpec {
            ecosystem: Ecosystem::LocalPath,
            raw_input: name.clone(),
            name,
            version: None,
            source_url: None,
            local_path: Some(path.to_path_buf()),
        }
    }

    #[test]
    fn local_archive_writes_complete_marker_and_reuses_sidecar_cache() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join("cache");
        let archive_path = temp.path().join("demo.zip");
        let zip_bytes = build_zip(&[
            ("package.json", br#"{"name":"demo-pkg","version":"1.2.3"}"#),
            ("index.js", b"module.exports = () => 'ok';\n"),
        ]);
        fs::write(&archive_path, &zip_bytes).unwrap();

        let target = local_target(&archive_path);
        let fetcher = make_fetcher(&cache_dir, false);
        let first = fetch_local(&fetcher, &target, &archive_path).unwrap();

        assert!(first.extract_dir.join(COMPLETE_MARKER).is_file());
        assert!(first
            .extract_dir
            .join(".antibluff_inventory.json")
            .is_file());
        assert_eq!(first.files.len(), 2);
        assert!(first
            .files
            .iter()
            .all(|f| !f.relative_path.starts_with(".antibluff_")));

        #[cfg(unix)]
        let first_ino = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(first.extract_dir.join("index.js"))
                .unwrap()
                .ino()
        };

        let second = fetch_local(&fetcher, &target, &archive_path).unwrap();
        assert_eq!(first.extract_dir, second.extract_dir);
        assert_eq!(first.files.len(), second.files.len());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let second_ino = fs::metadata(second.extract_dir.join("index.js"))
                .unwrap()
                .ino();
            assert_eq!(
                first_ino, second_ino,
                "cached local extract should be reused without re-unpacking"
            );
        }

        let refresh_fetcher = make_fetcher(&cache_dir, true);
        let refreshed = fetch_local(&refresh_fetcher, &target, &archive_path).unwrap();
        assert!(refreshed.extract_dir.join(COMPLETE_MARKER).is_file());
        assert!(refreshed
            .extract_dir
            .join(".antibluff_inventory.json")
            .is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let refreshed_ino = fs::metadata(refreshed.extract_dir.join("index.js"))
                .unwrap()
                .ino();
            assert_ne!(
                first_ino, refreshed_ino,
                "force_refresh should re-extract into a fresh directory"
            );
        }
    }

    #[test]
    fn local_tar_gz_preserves_nested_anomalies_across_cached_reuse() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join("cache");
        let inner_zip = build_zip(&[("payload.js", b"console.log('nested');\n")]);
        let outer_tgz = build_tar_gz(&[
            (
                "package/package.json",
                br#"{"name":"outer","version":"1.0.0"}"#,
            ),
            ("package/disguised.bin", &inner_zip),
        ]);
        let archive_path = temp.path().join("outer.tgz");
        fs::write(&archive_path, &outer_tgz).unwrap();

        let target = local_target(&archive_path);
        let fetcher = make_fetcher(&cache_dir, false);
        let first = fetch_local(&fetcher, &target, &archive_path).unwrap();
        let first_anomalies = first
            .metadata
            .get("nested_archive_anomalies")
            .cloned()
            .expect("first fetch should record disguised inner ZIP anomaly");

        let second = fetch_local(&fetcher, &target, &archive_path).unwrap();
        assert_eq!(
            second.metadata.get("nested_archive_anomalies"),
            Some(&first_anomalies),
            "cached reuse must preserve nested_archive_anomalies metadata"
        );
    }

    #[test]
    fn local_failed_extract_leaves_no_complete_marker_or_staging_dir() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join("cache");
        let bad_zip = temp.path().join("corrupt.zip");
        fs::write(&bad_zip, b"PK\x03\x04not-a-valid-zip-body").unwrap();

        let target = local_target(&bad_zip);
        let fetcher = make_fetcher(&cache_dir, false);
        assert!(fetch_local(&fetcher, &target, &bad_zip).is_err());

        let sha = sha256_bytes(b"PK\x03\x04not-a-valid-zip-body");
        assert!(!cache_dir.join(&sha).join(COMPLETE_MARKER).exists());
        let leftover_tmp = fs::read_dir(&cache_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp_local_"));
        assert!(
            !leftover_tmp,
            "failed extraction must clean up temporary staging directory"
        );
    }
}
