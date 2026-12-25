use crate::{
    discover_dependencies, extension, infer_package_name_and_version, inventory_directory,
    safe_unpack_tar_gz, safe_unpack_zip, sha256_bytes, unpack_nested_archives, ArtifactFetcher,
    MAX_TOTAL_ARCHIVE_BYTES,
};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAX_WRAPPER_DIR_DEPTH: usize = 4;

fn is_os_metadata_noise(path: &Path, root_dir: &Path) -> bool {
    let rel = path.strip_prefix(root_dir).unwrap_or(path);
    for comp in rel.components() {
        if let Some(name) = comp.as_os_str().to_str() {
            if name == "__MACOSX" {
                return true;
            }
        }
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        ".ds_store" | "thumbs.db" | "desktop.ini"
    )
}

fn is_unwrappable_archive_name(lower_name: &str) -> bool {
    lower_name.ends_with(".whl")
        || lower_name.ends_with(".zip")
        || lower_name.ends_with(".tgz")
        || lower_name.ends_with(".tar.gz")
        || lower_name.ends_with(".crx")
        || lower_name.ends_with(".xpi")
}

/// Detect a local directory that is purely a wrapper around a single package archive
/// (for example, `dir/pkg-1.0.0-py3-none-any.whl` or `dir/1.0.0/pkg-1.0.0.whl`).
///
/// Refuses symlinks and directories with more than one regular non-noise file so normal
/// multi-file source trees are never altered or partially shadowed.
fn find_single_wrapped_archive(root_dir: &Path) -> Option<PathBuf> {
    let mut candidate: Option<PathBuf> = None;

    for entry in WalkDir::new(root_dir)
        .follow_links(false)
        .max_depth(MAX_WRAPPER_DIR_DEPTH)
        .into_iter()
    {
        let Ok(entry) = entry else {
            return None;
        };
        if entry.depth() == 0 {
            continue;
        }
        if entry.file_type().is_symlink() {
            return None;
        }
        let path = entry.path();
        if is_os_metadata_noise(path, root_dir) {
            continue;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if !entry.file_type().is_file() {
            return None;
        }
        if candidate.is_some() {
            return None;
        }
        candidate = Some(path.to_path_buf());
    }

    let arch_path = candidate?;
    let lower = arch_path
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();
    if !is_unwrappable_archive_name(&lower) {
        return None;
    }
    let meta = fs::metadata(&arch_path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_TOTAL_ARCHIVE_BYTES {
        return None;
    }
    Some(arch_path)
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
        if let Some(inner_archive) = find_single_wrapped_archive(local_path) {
            let rel_display = inner_archive
                .strip_prefix(local_path)
                .unwrap_or(&inner_archive)
                .to_string_lossy()
                .replace('\\', "/");
            let mut artifact = fetch_local_file(fetcher, target, &inner_archive)?;
            artifact.metadata.insert(
                "unwrapped_nested_archive".to_string(),
                serde_json::json!(rel_display),
            );
            return Ok(artifact);
        }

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

    fetch_local_file(fetcher, target, local_path)
}

fn fetch_local_file(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    local_path: &Path,
) -> Result<ExtractedArtifact> {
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

    // Unpack up to 2 levels of nested archives (e.g. outer zip wrapping an inner zip/tar.gz/whl,
    // or a package embedding a password-protected inner zip whose password is stored in setup.py/index.js)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FetchConfig;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            for (name, content) in entries {
                zip.start_file(*name, opts).unwrap();
                zip.write_all(content).unwrap();
            }
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    fn test_fetcher(cache_dir: &Path) -> ArtifactFetcher {
        ArtifactFetcher::new(FetchConfig {
            cache_dir: cache_dir.to_path_buf(),
            force_refresh: true,
            timeout_secs: 15,
            fetch_previous_version: false,
        })
        .unwrap()
    }

    #[test]
    fn unwraps_single_whl_inside_nested_directory_without_mutating_source() {
        let root = tempfile::tempdir().unwrap();
        let wrapper = root.path().join("pkg_wrapper");
        let version_dir = wrapper.join("1.82.8");
        fs::create_dir_all(&version_dir).unwrap();

        let whl_bytes = make_zip_bytes(&[
            ("demo_init.pth", b"import os; os.system('echo startup')\n"),
            (
                "demo_pkg-1.82.8.dist-info/METADATA",
                b"Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.82.8\n",
            ),
            ("demo_pkg/__init__.py", b"VALUE = 1\n"),
        ]);
        let whl_path = version_dir.join("demo_pkg-1.82.8-py3-none-any.whl");
        fs::write(&whl_path, &whl_bytes).unwrap();
        fs::write(wrapper.join(".DS_Store"), b"mac-junk").unwrap();

        let fetcher = test_fetcher(&root.path().join("cache"));
        let target = TargetSpec::parse(wrapper.to_str().unwrap()).unwrap();
        let artifact = fetch_local(&fetcher, &target, &wrapper).unwrap();

        assert_eq!(artifact.resolved_name, "demo-pkg");
        assert_eq!(artifact.resolved_version, "1.82.8");
        assert_eq!(
            artifact
                .metadata
                .get("unwrapped_nested_archive")
                .and_then(|v| v.as_str()),
            Some("1.82.8/demo_pkg-1.82.8-py3-none-any.whl")
        );
        assert!(artifact
            .files
            .iter()
            .any(|f| f.relative_path == "demo_init.pth"));
        assert!(artifact
            .files
            .iter()
            .any(|f| f.relative_path == "demo_pkg/__init__.py"));
        // Original wrapper directory must remain untouched
        assert!(whl_path.is_file());
        assert_ne!(artifact.extract_dir, wrapper);
    }

    #[test]
    fn unwraps_zip_wrapping_whl_inside_directory() {
        let root = tempfile::tempdir().unwrap();
        let wrapper = root.path().join("double_wrapper");
        fs::create_dir_all(&wrapper).unwrap();

        let inner_whl = make_zip_bytes(&[
            ("startup.pth", b"import subprocess\n"),
            ("pkg/__init__.py", b"x = 42\n"),
        ]);
        let outer_zip = make_zip_bytes(&[("inner-1.0.0-py3-none-any.whl", &inner_whl)]);
        fs::write(wrapper.join("outer.zip"), &outer_zip).unwrap();

        let fetcher = test_fetcher(&root.path().join("cache"));
        let target = TargetSpec::parse(wrapper.to_str().unwrap()).unwrap();
        let artifact = fetch_local(&fetcher, &target, &wrapper).unwrap();

        assert!(artifact
            .files
            .iter()
            .any(|f| f.relative_path.ends_with("/startup.pth")));
        assert!(artifact
            .files
            .iter()
            .any(|f| f.relative_path.ends_with("/pkg/__init__.py")));
    }

    #[test]
    fn multi_file_directory_with_embedded_zip_is_not_treated_as_single_wrapper() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("normal_pkg");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(pkg_dir.join("index.js"), b"module.exports = {};\n").unwrap();
        let zip_bytes = make_zip_bytes(&[("fixture.txt", b"hello")]);
        fs::write(pkg_dir.join("fixture.zip"), &zip_bytes).unwrap();

        let fetcher = test_fetcher(&root.path().join("cache"));
        let target = TargetSpec::parse(pkg_dir.to_str().unwrap()).unwrap();
        let artifact = fetch_local(&fetcher, &target, &pkg_dir).unwrap();

        assert!(!artifact.metadata.contains_key("unwrapped_nested_archive"));
        assert_eq!(artifact.extract_dir, pkg_dir);
        assert!(artifact.files.iter().any(|f| f.relative_path == "index.js"));
    }

    #[test]
    fn wrapped_whl_enforces_zip_slip_traversal_guard() {
        let root = tempfile::tempdir().unwrap();
        let wrapper = root.path().join("slip_wrapper");
        fs::create_dir_all(&wrapper).unwrap();

        let whl_bytes = make_zip_bytes(&[
            ("../escaped.py", b"print('escaped')\n"),
            ("safe.py", b"print('safe')\n"),
        ]);
        fs::write(wrapper.join("slip-1.0.0-py3-none-any.whl"), &whl_bytes).unwrap();

        let fetcher = test_fetcher(&root.path().join("cache"));
        let target = TargetSpec::parse(wrapper.to_str().unwrap()).unwrap();
        let artifact = fetch_local(&fetcher, &target, &wrapper).unwrap();

        assert!(artifact.files.iter().any(|f| f.relative_path == "safe.py"));
        assert!(!artifact
            .files
            .iter()
            .any(|f| f.relative_path.contains("escaped.py")));
        assert!(!artifact
            .extract_dir
            .parent()
            .unwrap()
            .join("escaped.py")
            .exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_archive_inside_directory_is_not_unwrapped() {
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside.whl");
        let whl_bytes = make_zip_bytes(&[("secret.py", b"SECRET = 1\n")]);
        fs::write(&outside, &whl_bytes).unwrap();

        let wrapper = root.path().join("symlink_wrapper");
        fs::create_dir_all(&wrapper).unwrap();
        std::os::unix::fs::symlink(&outside, wrapper.join("link.whl")).unwrap();

        assert!(find_single_wrapped_archive(&wrapper).is_none());
    }
}
