use super::*;

/// A trimmed npm registry document: two versions, per-version maintainers and scripts,
/// `_npmUser`, `time` map and `dist` blocks.
fn npm_doc() -> Value {
    serde_json::json!({
        "name": "pkg",
        "time": {
            "created": "2024-01-01T00:00:00.000Z",
            "modified": "2024-06-02T00:00:00.000Z",
            "1.0.0": "2024-01-01T00:00:00.000Z",
            "1.1.0": "2024-05-01T00:00:00.000Z",
            "1.2.0": "2024-06-01T00:00:00.000Z"
        },
        "versions": {
            "1.1.0": {
                "maintainers": [{ "name": "alice" }],
                "_npmUser": { "name": "alice" },
                "scripts": { "test": "echo test" },
                "dependencies": { "left-pad": "^1.0.0" },
                "dist": {
                    "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.1.0.tgz",
                    "integrity": "sha512-prev"
                }
            },
            "1.2.0": {
                "maintainers": [{ "name": "bob" }],
                "_npmUser": { "name": "mallory" },
                "scripts": { "postinstall": "node setup.js" },
                "dist": {
                    "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.2.0.tgz",
                    "integrity": "sha512-cur",
                    "attestations": { "url": "https://example.test/attest", "proxied": false }
                }
            }
        }
    })
}

#[test]
fn npm_metadata_extraction_matches_the_full_path() {
    let doc = npm_doc();
    let meta = npm::npm_registry_metadata(&doc, "1.2.0", None).unwrap();
    assert_eq!(meta.get("publisher").unwrap(), "mallory");
    assert_eq!(
        meta.get("npm_scripts").unwrap()["postinstall"],
        "node setup.js"
    );
    assert_eq!(meta.get("maintainers").unwrap()[0]["name"], "bob");
    assert_eq!(
        meta.get("first_published_at").unwrap(),
        "2024-01-01T00:00:00.000Z"
    );
    assert_eq!(
        meta.get("published_at").unwrap(),
        "2024-06-01T00:00:00.000Z"
    );
    assert_eq!(meta.get("version_count").unwrap(), 3);
    assert_eq!(meta.get("provenance_attested").unwrap(), true);
    // The previous release's facts come from the same document.
    assert_eq!(meta.get("previous_version").unwrap(), "1.1.0");
    assert_eq!(meta.get("previous_scripts").unwrap()["test"], "echo test");
    assert_eq!(
        meta.get("previous_maintainers").unwrap()[0]["name"],
        "alice"
    );
    assert_eq!(meta.get("previous_publisher").unwrap(), "alice");
    assert_eq!(
        meta.get("previous_download_url").unwrap(),
        "https://registry.npmjs.org/pkg/-/pkg-1.1.0.tgz"
    );
    // Established release (>= 30 days old): 1.1.0 again, not recorded separately.
    assert!(!meta.contains_key("established_download_url"));
}

#[test]
fn npm_metadata_fails_for_an_unknown_version() {
    let doc = npm_doc();
    assert!(npm::npm_registry_metadata(&doc, "9.9.9", None).is_err());
}

#[test]
fn stripping_removes_every_artifact_download_url() {
    let doc = npm_doc();
    let mut meta = npm::npm_registry_metadata(&doc, "1.2.0", None).unwrap();
    assert!(meta.contains_key("previous_download_url"));
    strip_artifact_download_urls(&mut meta);
    for key in ARTIFACT_DOWNLOAD_URL_KEYS {
        assert!(!meta.contains_key(key), "{key} must be gone");
    }
    // The provenance signals survive the strip.
    assert!(meta.contains_key("previous_version"));
    assert!(meta.contains_key("previous_maintainers"));
    assert!(meta.contains_key("previous_scripts"));
    assert!(meta.contains_key("first_published_at"));
    assert!(meta.contains_key("version_count"));
    assert!(meta.contains_key("npm_scripts"));
}

#[test]
fn no_registry_metadata_source_for_homebrew() {
    // The formula API has no per-version release history; brew targets stay pure
    // on-device. The lookup must say so rather than return an empty map.
    let dir = tempfile::tempdir().unwrap();
    let fetcher = crate::ArtifactFetcher::new(crate::FetchConfig {
        cache_dir: dir.path().to_path_buf(),
        force_refresh: false,
        timeout_secs: 5,
        fetch_previous_version: true,
    })
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let result = rt.block_on(fetch_registry_metadata(
        &fetcher,
        Ecosystem::Homebrew,
        "jq",
        "1.7",
    ));
    assert!(result.is_err());
}
