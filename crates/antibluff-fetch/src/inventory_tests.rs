//! On-disk inventory and dependency discovery through **file symlinks** — the Homebrew
//! layout symlinks every file of a package into `node_modules` while the real bytes live
//! in the Cellar, and the inventory used to see "zero deliverable files" for exactly that
//! shape (`corepack`). Directory symlinks must stay unfollowed so a crafted link to `/`
//! cannot balloon the walk across the disk.

#![cfg(unix)]

use crate::inventory::{discover_dependencies, inventory_directory};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(parent: &Path, rel: &str, body: &str) -> std::path::PathBuf {
    let abs = parent.join(rel);
    fs::create_dir_all(abs.parent().unwrap()).unwrap();
    fs::write(&abs, body).unwrap();
    abs
}

#[cfg(unix)]
#[test]
fn inventory_follows_file_symlinks_and_skips_dir_links_and_dangling() {
    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside");
    let pkg = temp.path().join("pkg");
    fs::create_dir_all(outside.join("otherdir")).unwrap();
    fs::create_dir_all(&pkg).unwrap();

    // The Cellar side: the real bytes, outside the scanned package directory.
    let target = write(
        &outside,
        "target.js",
        "module.exports = function real() {};\n",
    );
    let target_size = fs::metadata(&target).unwrap().len();
    write(&outside, "otherdir/never.txt", "not through the link\n");

    // The node_modules side: a real file, a file symlink, a dangling link, and a dir link.
    write(&pkg, "real.txt", "local file\n");
    symlink(&target, pkg.join("link.js")).unwrap();
    symlink("../outside/missing.js", pkg.join("dangling.js")).unwrap();
    symlink("../outside/otherdir", pkg.join("dirlink")).unwrap();

    let files = inventory_directory(&pkg).unwrap();
    let mut names: Vec<&str> = files.iter().map(|f| f.relative_path.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec!["link.js", "real.txt"],
        "the file symlink is followed; the dangling link and the directory link are skipped"
    );
    let link = files.iter().find(|f| f.relative_path == "link.js").unwrap();
    assert_eq!(
        link.size_bytes, target_size,
        "the recorded size is the target's, not the link path's length"
    );
    assert!(matches!(link.kind, antibluff_core::FileKind::JavaScript));
    // The file is recorded at its package location; reading through it yields the target.
    assert!(
        fs::read_to_string(&link.absolute_path)
            .unwrap()
            .contains("function real()"),
        "absolute_path reads through the symlink"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_manifest_declares_dependencies() {
    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside");
    let pkg = temp.path().join("pkg");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&pkg).unwrap();

    let manifest = write(
        &outside,
        "package.json",
        r#"{"name":"symlinked-pkg","version":"1.0.0","dependencies":{"left-pad":"^1.0.0"}}"#,
    );
    symlink(&manifest, pkg.join("package.json")).unwrap();

    let deps = discover_dependencies(&pkg, antibluff_core::Ecosystem::Npm);
    assert!(
        deps.iter().any(|d| d.name.contains("left-pad")),
        "the symlinked package.json still declares its dependencies: {deps:?}"
    );
}

#[cfg(unix)]
#[test]
fn sidecar_round_trips_followed_metadata_for_symlinked_files() {
    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside");
    let pkg = temp.path().join("pkg");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&pkg).unwrap();

    let target = write(&outside, "target.js", "module.exports = 1;\n");
    symlink(&target, pkg.join("link.js")).unwrap();
    write(&pkg, "real.txt", "local\n");
    // The sidecar path engages when the walk is over a finished extract; simulate that.
    fs::write(pkg.join(".antibluff_complete"), b"ok").unwrap();

    let first = inventory_directory(&pkg).unwrap();
    let second = inventory_directory(&pkg).unwrap();
    assert_eq!(
        first.len(),
        second.len(),
        "the sidecar must validate, not rehash"
    );
    assert_eq!(
        first
            .iter()
            .map(|f| (f.relative_path.clone(), f.size_bytes, f.sha256.clone()))
            .collect::<Vec<_>>(),
        second
            .iter()
            .map(|f| (f.relative_path.clone(), f.size_bytes, f.sha256.clone()))
            .collect::<Vec<_>>(),
        "a cached symlinked file keeps its followed size and content hash"
    );
    let link = first.iter().find(|f| f.relative_path == "link.js").unwrap();
    assert_eq!(
        link.size_bytes,
        fs::metadata(&target).unwrap().len(),
        "the recorded size is the target's, not the link path's length"
    );
}
