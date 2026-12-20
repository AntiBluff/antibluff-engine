//! Embeds an identifier of the detection logic so every `ScanReport` records what produced it.
//!
//! The identifier is a SHA-256 over the files that decide a verdict: the manifest, sources and
//! embedded rule files of every crate under `crates/` except the ones listed in
//! `NOT_DETECTION_CRATES`, plus the workspace manifest. The same files give the same identifier
//! whether or not they are committed, and editing docs, tests or the CLI leaves it unchanged.
//! Cargo re-runs this script whenever one of the hashed paths changes.
//!
//! Dependency versions resolved by the final binary's `Cargo.lock` are not part of the hash.

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// Crates that present results but cannot change one. Every other crate under `crates/` is
/// hashed, so a new detection crate is covered without being listed anywhere.
const NOT_DETECTION_CRATES: &[&str] = &["antibluff-cli"];

/// Top-level entries of a crate that are not compiled into a scanner.
const NOT_DETECTION_INPUT: &[&str] = &["tests", "benches", "examples", "target"];

fn main() {
    let engine_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let crates_dir = engine_dir
        .parent()
        .expect("antibluff-engine lives in <workspace>/crates/")
        .to_path_buf();
    let workspace_root = crates_dir
        .parent()
        .expect("crates/ lives in the workspace root")
        .to_path_buf();

    println!("cargo:rerun-if-changed={}", crates_dir.display());
    let mut files: Vec<PathBuf> = Vec::new();
    for crate_dir in visible_entries(&crates_dir) {
        if !crate_dir.join("Cargo.toml").is_file() || is_listed(&crate_dir, NOT_DETECTION_CRATES) {
            continue;
        }
        println!("cargo:rerun-if-changed={}", crate_dir.display());
        for entry in visible_entries(&crate_dir) {
            if is_listed(&entry, NOT_DETECTION_INPUT) {
                continue;
            }
            collect_files(&entry, &mut files);
        }
    }
    let workspace_manifest = workspace_root.join("Cargo.toml");
    if workspace_manifest.is_file() {
        println!("cargo:rerun-if-changed={}", workspace_manifest.display());
        files.push(workspace_manifest);
    }

    // Hash workspace-relative paths so the identifier does not depend on where the checkout is.
    let mut inputs: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|path| (relative_name(&path, &workspace_root), path))
        .collect();
    inputs.sort();

    let mut hasher = Sha256::new();
    for (name, path) in &inputs {
        let bytes = fs::read(path)
            .unwrap_or_else(|err| panic!("cannot read detection source {}: {err}", path.display()));
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    let digest = hasher.finalize();
    let short: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    println!("cargo:rustc-env=ANTIBLUFF_BUILD_ID=src.{short}");
}

/// Entries of `dir` in name order, without dotfiles (`.DS_Store`, editor swap files).
fn visible_entries(dir: &Path) -> Vec<PathBuf> {
    let listing =
        fs::read_dir(dir).unwrap_or_else(|err| panic!("cannot list {}: {err}", dir.display()));
    let mut entries: Vec<PathBuf> = listing
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| !name.starts_with('.'))
        })
        .collect();
    entries.sort();
    entries
}

fn is_listed(path: &Path, names: &[&str]) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| names.contains(&name))
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    // `symlink_metadata` so a link to a directory is not followed into a cycle.
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_dir() {
        println!("cargo:rerun-if-changed={}", path.display());
        for entry in visible_entries(path) {
            collect_files(&entry, out);
        }
    } else if meta.is_file() || path.is_file() {
        println!("cargo:rerun-if-changed={}", path.display());
        out.push(path.to_path_buf());
    }
}

fn relative_name(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
