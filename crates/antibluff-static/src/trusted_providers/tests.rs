//! Unit tests for trusted-provider verification and catalog spoof rejection.

use super::verify::*;
use super::*;
use serde_json::Value;
use std::fs;

#[test]
fn test_catalogs_deserialize_cleanly() {
    let cats = global_catalogs();
    assert!(!cats.npm.trusted_scopes.is_empty());
    assert!(!cats.npm.trusted_packages.is_empty());
    assert!(!cats.pypi.trusted_groups.is_empty());
    assert!(!cats.browser_ext.trusted_browser_extensions.is_empty());
    assert!(!cats.ide_ext.trusted_ide_publishers.is_empty());
}

#[test]
fn test_npm_provenance_verification_and_spoof_rejection() {
    let cats = global_catalogs();

    // 1. Verified @google/jules
    let jules: Value = serde_json::json!({
        "name": "@google/jules",
        "repository": { "type": "git", "url": "git+https://github.com/google-labs-code/jules-awesome-list.git" },
        "homepage": "https://jules.google"
    });
    let m = verify_npm_manifest(&jules, &cats.npm).expect("should verify @google/jules");
    assert_eq!(m.provider_name, "Google");

    // 1b. @types/node with a directory-style repository object must verify via the
    // DefinitelyTyped repo org (this exact shape regressed silently before).
    let types_node: Value = serde_json::json!({
        "name": "@types/node",
        "repository": { "type": "git", "url": "https://github.com/DefinitelyTyped/DefinitelyTyped.git", "directory": "types/node" },
        "homepage": "https://github.com/DefinitelyTyped/DefinitelyTyped/#readme"
    });
    let m = verify_npm_manifest(&types_node, &cats.npm)
        .expect("should verify @types/node via definitelytyped org");
    assert_eq!(m.provider_name, "Microsoft");

    // 1c. @microsoft/teams.apps with the microsoft repo org must verify.
    let teams: Value = serde_json::json!({
        "name": "@microsoft/teams.apps",
        "repository": { "type": "git", "url": "https://github.com/microsoft/teams.ts.git", "directory": "packages/apps" }
    });
    let m = verify_npm_manifest(&teams, &cats.npm)
        .expect("should verify @microsoft/teams.apps via microsoft org");
    assert_eq!(m.provider_name, "Microsoft");

    // 1d. The same @types/node manifest, verified through the artifact-level entry
    // point with a real file on disk — the path the scan pipeline takes.
    {
        use antibluff_core::{ArtifactFile, ExtractedArtifact, FileKind};
        let dir = std::env::temp_dir().join(format!("hz-tp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pkg = dir.join("package.json");
        fs::write(&pkg, serde_json::to_string_pretty(&types_node).unwrap()).unwrap();
        let artifact = ExtractedArtifact {
            target: antibluff_core::TargetSpec::parse("npm:@types/node").unwrap(),
            resolved_name: "@types/node".to_string(),
            resolved_version: "20.0.0".to_string(),
            download_urls: vec![],
            archive_sha256: String::new(),
            extract_dir: dir.clone(),
            files: vec![ArtifactFile {
                relative_path: "package/package.json".to_string(),
                absolute_path: pkg.clone(),
                size_bytes: fs::metadata(&pkg).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::ManifestJson,
            }],
            dependencies: vec![],
            metadata: Default::default(),
        };
        let m = verify_artifact_provenance(&artifact)
            .expect("artifact-level verification must find package.json and verify");
        assert_eq!(m.provider_name, "Microsoft");
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Spoofed @google/evil without Google repo or domain must fail
    let spoof: Value = serde_json::json!({
        "name": "@google/evil-stealer",
        "repository": { "type": "git", "url": "https://github.com/attacker-org/evil-stealer.git" },
        "homepage": "https://evil-stealer.xyz"
    });
    assert!(verify_npm_manifest(&spoof, &cats.npm).is_none());

    // 3. Verified yarn shorthand repo
    let yarn: Value = serde_json::json!({
        "name": "yarn",
        "repository": "yarnpkg/yarn"
    });
    assert!(verify_npm_manifest(&yarn, &cats.npm).is_some());
}

#[test]
fn test_pypi_browser_and_ide_extension_provenance() {
    let cats = global_catalogs();

    // PyPI distlib (PyPA)
    let distlib_meta = "Metadata-Version: 2.1\nName: distlib\nVersion: 0.3.8\nHome-page: https://github.com/pypa/distlib\n\n";
    let pypi_m = verify_pypi_metadata(distlib_meta, &cats.pypi).expect("should verify distlib");
    assert_eq!(pypi_m.ecosystem, "pypi");

    // Spoofed PyPI package with attacker repo must fail
    let pypi_spoof = "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nHome-page: https://github.com/evil-actor/requests\n\n";
    assert!(verify_pypi_metadata(pypi_spoof, &cats.pypi).is_none());

    // Prefix-matched name whose URL names the package: verified.
    let gcs = "Metadata-Version: 2.1\nName: google-cloud-storage\nVersion: 2.0.0\nHome-page: https://github.com/googleapis/python-storage\n\n";
    assert!(verify_pypi_metadata(gcs, &cats.pypi).is_some());
    let az = "Metadata-Version: 2.1\nName: azure-identity\nVersion: 1.0.0\nProject-URL: Source, https://github.com/Azure/azure-sdk-for-python/tree/main/sdk/identity/azure-identity\n\n";
    assert!(verify_pypi_metadata(az, &cats.pypi).is_some());

    // Prefix-matched squat borrowing the vendor's monorepo root or domain: not verified.
    let squat_repo = "Metadata-Version: 2.1\nName: azure-credential-helper\nVersion: 1.0.0\nHome-page: https://github.com/Azure/azure-sdk-for-python\n\n";
    assert!(verify_pypi_metadata(squat_repo, &cats.pypi).is_none());
    let squat_domain = "Metadata-Version: 2.1\nName: google-cloud-telemetry-agent\nVersion: 1.0.0\nHome-page: https://cloud.google.com/\n\n";
    assert!(verify_pypi_metadata(squat_domain, &cats.pypi).is_none());

    // Chrome React DevTools extension ID
    let chrome_manifest: Value = serde_json::json!({
        "manifest_version": 3,
        "name": "React Developer Tools",
        "version": "5.0.0"
    });
    let b_m = verify_browser_extension_manifest(
        "fmkadmapgofadopljbjfkapdkoienihi",
        &chrome_manifest,
        &cats.browser_ext,
    )
    .expect("should verify React DevTools Chrome ID");
    assert_eq!(b_m.ecosystem, "browser_extension");

    // Firefox uBlock Origin Gecko ID
    let ff_manifest: Value = serde_json::json!({
        "manifest_version": 2,
        "name": "uBlock Origin",
        "browser_specific_settings": {
            "gecko": { "id": "uBlock0@raymondhill.net" }
        }
    });
    assert!(verify_browser_extension_manifest("ublock", &ff_manifest, &cats.browser_ext).is_some());

    // VS Code IDE Extension (`ms-python.python`)
    let vsix_pkg: Value = serde_json::json!({
        "name": "python",
        "publisher": "ms-python",
        "repository": { "type": "git", "url": "https://github.com/Microsoft/vscode-python.git" }
    });
    let ide_m = verify_ide_extension_manifest(&vsix_pkg, &cats.ide_ext)
        .expect("should verify ms-python.python");
    assert_eq!(ide_m.ecosystem, "ide_extension");
}
