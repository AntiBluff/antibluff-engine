use super::inventory::inventory_directory;
use super::unpack::{find_npm_extract_by_integrity, remember_npm_extract};
use super::versions::{compare_versions, established_release, is_prerelease, previous_release};
use std::cmp::Ordering;

#[test]
fn orders_semver_and_pep440_loosely() {
    assert_eq!(compare_versions("1.0.0-rc.12", "1.0.0"), Ordering::Less);
    assert_eq!(compare_versions("1.0.0", "1.0.0.1"), Ordering::Less);
    assert_eq!(compare_versions("4.21.2", "5.0.1"), Ordering::Less);
    assert_eq!(compare_versions("10.9.2", "11.0.0-beta.1"), Ordering::Less);
    assert_eq!(
        compare_versions("2024.12.23", "2024.12.23.232812.dev0"),
        Ordering::Less
    );
    assert_eq!(compare_versions("2.0rc1", "2.0"), Ordering::Less);
    assert_eq!(compare_versions("1.10.0", "1.9.9"), Ordering::Greater);
}

#[test]
fn previous_release_stays_on_the_same_line() {
    let hist = [
        ("4.21.1", Some("2024-10-08")),
        ("5.0.1", Some("2024-10-09")),
        ("4.21.2", Some("2024-11-07")),
        ("11.0.0-beta.1", Some("2024-11-01")),
        ("10.9.1", Some("2023-01-01")),
        ("10.9.2", Some("2024-11-05")),
    ];
    let it = || hist.iter().map(|(v, t)| (*v, *t));
    assert_eq!(
        previous_release("4.21.2", Some("2024-11-07"), it()),
        Some("4.21.1")
    );
    assert_eq!(
        previous_release("10.9.2", Some("2024-11-05"), it()),
        Some("10.9.1")
    );
    assert_eq!(previous_release("4.21.1", Some("2024-10-08"), it()), None);

    // Stable release skips the nightlies published after the last stable one.
    let nightly = [
        ("2024.12.13", Some("2024-12-13")),
        ("2024.12.15.232913.dev0", Some("2024-12-15")),
        ("2024.12.23", Some("2024-12-23")),
    ];
    let it2 = || nightly.iter().map(|(v, t)| (*v, *t));
    assert_eq!(
        previous_release("2024.12.23", Some("2024-12-23"), it2()),
        Some("2024.12.13")
    );
    // The established release is the newest one that was already public at the cutoff.
    let weekly = [
        ("1.0.0", Some("2024-01-01T00:00:00.000Z")),
        ("1.1.0", Some("2024-03-01T00:00:00.000Z")),
        ("1.2.0", Some("2024-03-25T00:00:00.000Z")),
        ("1.3.0", Some("2024-04-01T00:00:00.000Z")),
    ];
    let it3 = || weekly.iter().map(|(v, t)| (*v, *t));
    assert_eq!(
        established_release(
            "1.3.0",
            Some("2024-04-01T00:00:00.000Z"),
            "2024-03-05T00:00:00",
            it3()
        ),
        Some("1.1.0")
    );
    assert_eq!(
        established_release(
            "1.3.0",
            Some("2024-04-01T00:00:00.000Z"),
            "2023-12-01T00:00:00",
            it3()
        ),
        None
    );
    assert!(is_prerelease("1.0.0-rc.1"));
    assert!(is_prerelease("15.2.0-canary.3"));
    assert!(!is_prerelease("1.0.0.post1"));
    assert!(!is_prerelease("2024.12.23"));
}

#[test]
fn npm_integrity_index_skips_a_second_download_lookup() {
    let temp = tempfile::tempdir().unwrap();
    let cache = temp.path();
    let sha = "ab".repeat(32);
    let extract = cache.join(format!("npm_{sha}"));
    std::fs::create_dir_all(&extract).unwrap();
    std::fs::write(extract.join(".antibluff_complete"), b"ok").unwrap();
    remember_npm_extract(cache, "sha512-abc", &sha).unwrap();
    assert_eq!(
        find_npm_extract_by_integrity(cache, "sha512-abc"),
        Some(extract)
    );
    assert!(find_npm_extract_by_integrity(cache, "sha512-other").is_none());
}

#[test]
fn inventory_sidecar_reuses_hashes_until_a_file_changes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("pkg");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.js"), "console.log(1)\n").unwrap();
    std::fs::write(root.join(".antibluff_complete"), b"ok").unwrap();

    let first = inventory_directory(&root).unwrap();
    assert!(root.join(".antibluff_inventory.json").is_file());
    let second = inventory_directory(&root).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].sha256, second[0].sha256);
    assert_eq!(first[0].relative_path, "a.js");

    std::fs::write(root.join("a.js"), "console.log(2)\n").unwrap();
    let third = inventory_directory(&root).unwrap();
    assert_ne!(first[0].sha256, third[0].sha256);
    assert!(third
        .iter()
        .all(|f| f.relative_path != ".antibluff_inventory.json"));
}
