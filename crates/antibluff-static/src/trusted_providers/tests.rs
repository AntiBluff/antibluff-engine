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

fn mock_finding(
    rule_id: &str,
    title: &str,
    severity: antibluff_core::Severity,
    confidence: antibluff_core::Confidence,
    engine: antibluff_core::DetectionEngine,
) -> antibluff_core::Finding {
    antibluff_core::Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        description: "synthetic test finding".to_string(),
        severity,
        confidence,
        category: antibluff_core::ThreatCategory::SuspiciousBinaryCapability,
        engine,
        file_path: Some("bin/tool".to_string()),
        file_kind: Some(antibluff_core::FileKind::NativeMachO),
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: None,
    }
}

fn empty_artifact() -> antibluff_core::ExtractedArtifact {
    antibluff_core::ExtractedArtifact {
        target: antibluff_core::TargetSpec::parse("npm:@google/jules").unwrap(),
        resolved_name: "@google/jules".to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: std::env::temp_dir(),
        files: vec![],
        dependencies: vec![],
        metadata: Default::default(),
    }
}

#[test]
fn layer1_bin_and_ghidra_gate_enforces_high_severity_floor() {
    use antibluff_core::{Confidence, DetectionEngine, Severity};

    let artifact = empty_artifact();

    let non_blocking = [
        mock_finding(
            "BIN-CODESIGN-ADHOC-001",
            "Ad-hoc Signed Mach-O Binary",
            Severity::Low,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-PACKAGED-RUNTIME-001",
            "Packaged Node.js SEA Runtime",
            Severity::Low,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-CAP-EXEC-NET-001",
            "Native Binary Combines Network and Exec Imports",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-PACKED-001",
            "High-Entropy Standard Section",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra Single-Primitive Sink",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GhidraDecompiler,
        ),
        mock_finding(
            "BIN-STR-001",
            "Already De-escalated Binary String",
            Severity::High,
            Confidence::Low,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Already De-escalated Ghidra Finding",
            Severity::Critical,
            Confidence::Low,
            DetectionEngine::GhidraDecompiler,
        ),
    ];

    for f in non_blocking {
        let mut out = crate::StaticScanOutput::default();
        out.findings.push(f.clone());
        assert!(
            !has_hard_compromise_invariant(&artifact, &out),
            "expected {} ({:?}/{:?}) NOT to trip Layer 1",
            f.rule_id,
            f.severity,
            f.confidence
        );
    }

    let blocking = [
        mock_finding(
            "BIN-MASQUERADE-EXT-001",
            "Native Binary Disguised as .py",
            Severity::Critical,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-COMPRESSED-PAYLOAD-001",
            "Embedded Compressed Payload",
            Severity::High,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-RWX-001",
            "RWX Memory Segment",
            Severity::High,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-STR-001",
            "Suspicious Embedded Strings",
            Severity::High,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-PACKED-001",
            "UPX Packed Section",
            Severity::High,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-CAP-EXEC-NET-001",
            "Exec + Net Imports with High-Risk Strings",
            Severity::High,
            Confidence::Medium,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra Shell Exec Function",
            Severity::High,
            Confidence::High,
            DetectionEngine::GhidraDecompiler,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra C2 Backdoor Function",
            Severity::Critical,
            Confidence::High,
            DetectionEngine::GhidraDecompiler,
        ),
    ];

    for f in blocking {
        let mut out = crate::StaticScanOutput::default();
        out.findings.push(f.clone());
        assert!(
            has_hard_compromise_invariant(&artifact, &out),
            "expected {} ({:?}/{:?}) to trip Layer 1",
            f.rule_id,
            f.severity,
            f.confidence
        );
    }
}

#[test]
fn low_and_medium_bin_findings_allow_layer2_hook_deescalation() {
    use antibluff_core::{
        ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Severity,
    };

    let dir = std::env::temp_dir().join(format!("ab-tp-bin-layer1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pkg = dir.join("package.json");
    let manifest = serde_json::json!({
        "name": "@google/jules",
        "repository": { "type": "git", "url": "git+https://github.com/google-labs-code/jules-awesome-list.git" },
        "homepage": "https://jules.google",
        "scripts": { "postinstall": "node install.js" }
    });
    fs::write(&pkg, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    let install_js = dir.join("install.js");
    fs::write(&install_js, "console.log('verified setup');\n").unwrap();

    let artifact = ExtractedArtifact {
        target: antibluff_core::TargetSpec::parse("npm:@google/jules").unwrap(),
        resolved_name: "@google/jules".to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir.clone(),
        files: vec![
            ArtifactFile {
                relative_path: "package/package.json".to_string(),
                absolute_path: pkg.clone(),
                size_bytes: fs::metadata(&pkg).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::ManifestJson,
            },
            ArtifactFile {
                relative_path: "package/install.js".to_string(),
                absolute_path: install_js.clone(),
                size_bytes: fs::metadata(&install_js).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::JavaScript,
            },
        ],
        dependencies: vec![],
        metadata: Default::default(),
    };

    let hook = mock_finding(
        "MANIFEST-NPM-HOOK-001",
        "Lifecycle install hook",
        Severity::High,
        Confidence::High,
        DetectionEngine::ManifestAudit,
    );

    // Low/Medium binary findings must not block Layer-2 operational de-escalation.
    let mut allowed_out = crate::StaticScanOutput::default();
    allowed_out.findings.push(hook.clone());
    allowed_out.findings.push(mock_finding(
        "BIN-CODESIGN-ADHOC-001",
        "Ad-hoc Signed Mach-O Binary",
        Severity::Low,
        Confidence::High,
        DetectionEngine::GoblinBinary,
    ));
    allowed_out.findings.push(mock_finding(
        "BIN-CAP-EXEC-NET-001",
        "Exec + Net Imports",
        Severity::Medium,
        Confidence::Medium,
        DetectionEngine::GoblinBinary,
    ));
    assert!(verify_trusted_provider_findings(&artifact, &mut allowed_out).is_some());
    assert!(allowed_out
        .findings
        .iter()
        .all(|f| f.confidence == Confidence::Low));

    // A High binary finding must trip Layer 1 and preserve full confidence on all findings.
    let mut blocked_out = crate::StaticScanOutput::default();
    blocked_out.findings.push(hook);
    blocked_out.findings.push(mock_finding(
        "BIN-RWX-001",
        "RWX Memory Segment",
        Severity::High,
        Confidence::High,
        DetectionEngine::GoblinBinary,
    ));
    assert!(verify_trusted_provider_findings(&artifact, &mut blocked_out).is_some());
    assert!(blocked_out
        .findings
        .iter()
        .all(|f| f.confidence == Confidence::High));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn post_binary_deescalation_lowers_stacked_low_medium_binary_and_ghidra_capabilities() {
    use antibluff_core::{Confidence, DetectionEngine, RiskVerdict, ScanReport, Severity};

    let artifact = empty_artifact();
    let mut findings = vec![
        mock_finding(
            "BIN-CODESIGN-ADHOC-001",
            "Ad-hoc Signed Mach-O Binary",
            Severity::Low,
            Confidence::High,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "BIN-CAP-EXEC-NET-001",
            "Native Binary Combines Network and Exec Imports",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra Decompiled Function 'dial' @ 0x1000 Invokes Sensitive Sink(s)",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GhidraDecompiler,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra Decompiled Function 'spawn_helper' @ 0x2000 Invokes Sensitive Sink(s)",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GhidraDecompiler,
        ),
    ];

    // Stacked Low + Medium binary/Ghidra findings cross SUSPICIOUS before de-escalation.
    let (_, before_verdict) = ScanReport::compute_score_and_verdict(&findings);
    assert_eq!(before_verdict, RiskVerdict::Suspicious);

    let lowered = deescalate_trusted_provider_binary_findings(&artifact, &mut findings);
    assert_eq!(lowered, 4);
    assert_eq!(findings.len(), 4);
    assert!(findings.iter().all(|f| f.confidence == Confidence::Low));
    assert_eq!(
        deescalate_trusted_provider_binary_findings(&artifact, &mut findings),
        0
    );

    let (after_score, after_verdict) = ScanReport::compute_score_and_verdict(&findings);
    assert_eq!(after_score, 0);
    assert_eq!(after_verdict, RiskVerdict::Clean);
}

#[test]
fn post_binary_deescalation_blocks_when_any_hard_invariant_present() {
    use antibluff_core::{Confidence, DetectionEngine, Severity};

    let artifact = empty_artifact();

    // Case 1: High Ghidra finding alongside Medium binary capability findings.
    let mut with_high_ghidra = vec![
        mock_finding(
            "BIN-CAP-EXEC-NET-001",
            "Exec + Net Imports",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GoblinBinary,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra Shell Exec Function",
            Severity::High,
            Confidence::High,
            DetectionEngine::GhidraDecompiler,
        ),
    ];
    assert_eq!(
        deescalate_trusted_provider_binary_findings(&artifact, &mut with_high_ghidra),
        0
    );
    assert_eq!(with_high_ghidra[0].confidence, Confidence::Medium);
    assert_eq!(with_high_ghidra[1].confidence, Confidence::High);

    // Case 2: Non-binary Layer-1 invariant (DEOBF-*) alongside Medium Ghidra capability.
    let mut with_deobf = vec![
        mock_finding(
            "DEOBF-ENTROPY-001",
            "Obfuscated Payload",
            Severity::High,
            Confidence::High,
            DetectionEngine::Deobfuscator,
        ),
        mock_finding(
            "GHIDRA-SINK-001",
            "Ghidra Single-Primitive Sink",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::GhidraDecompiler,
        ),
    ];
    assert_eq!(
        deescalate_trusted_provider_binary_findings(&artifact, &mut with_deobf),
        0
    );
    assert_eq!(with_deobf[1].confidence, Confidence::Medium);
}

#[test]
fn layer1_provenance_takeover_gate_blocks_unattested_and_allows_attested() {
    use antibluff_core::{Confidence, DetectionEngine, Severity};

    let unattested = empty_artifact();
    let mut attested = empty_artifact();
    attested
        .metadata
        .insert("provenance_attested".to_string(), serde_json::json!(true));

    let takeover_findings = [
        mock_finding(
            "PROVENANCE-PUBLISHER-CHANGE-001",
            "Publisher Changed",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-PUBLISHER-CHANGE-001",
            "Publisher Changed With Behaviour",
            Severity::High,
            Confidence::Medium,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-HOOK-INTRODUCED-001",
            "Install Hook Introduced",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-HOOK-INTRODUCED-001",
            "Install Hook Introduced With Inline Payload",
            Severity::High,
            Confidence::Medium,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-NEW-INDICATOR-001",
            "Surgical New Indicator",
            Severity::High,
            Confidence::High,
            DetectionEngine::ManifestAudit,
        ),
    ];

    for f in &takeover_findings {
        let slice = std::slice::from_ref(f);
        assert!(
            has_provenance_takeover_signal(&unattested, slice),
            "expected unattested {} ({:?}/{:?}) to trigger provenance takeover",
            f.rule_id,
            f.severity,
            f.confidence
        );
        assert!(
            has_hard_compromise_invariant_in_findings(&unattested, slice),
            "expected unattested {} ({:?}/{:?}) to trip Layer 1",
            f.rule_id,
            f.severity,
            f.confidence
        );
        assert!(
            !has_provenance_takeover_signal(&attested, slice),
            "attested release should not trip provenance takeover on {}",
            f.rule_id
        );
        assert!(
            !has_hard_compromise_invariant_in_findings(&attested, slice),
            "attested release should not trip Layer 1 on {}",
            f.rule_id
        );
    }

    let non_takeover = [
        mock_finding(
            "PROVENANCE-NEW-INDICATOR-001",
            "Non-Surgical New Indicator",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-NEW-INDICATOR-001",
            "Downgraded New Indicator",
            Severity::High,
            Confidence::Low,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-NEW-PACKAGE-001",
            "Brand-New Package",
            Severity::Medium,
            Confidence::Medium,
            DetectionEngine::ManifestAudit,
        ),
        mock_finding(
            "PROVENANCE-PUBLISHER-CHANGE-001",
            "Downgraded Publisher Change",
            Severity::Medium,
            Confidence::Low,
            DetectionEngine::ManifestAudit,
        ),
    ];

    for f in &non_takeover {
        let slice = std::slice::from_ref(f);
        assert!(
            !has_provenance_takeover_signal(&unattested, slice),
            "expected {} ({:?}/{:?}) NOT to trigger provenance takeover",
            f.rule_id,
            f.severity,
            f.confidence
        );
        assert!(
            !has_hard_compromise_invariant_in_findings(&unattested, slice),
            "expected {} ({:?}/{:?}) NOT to trip Layer 1",
            f.rule_id,
            f.severity,
            f.confidence
        );
    }
}

#[test]
fn reconcile_post_provenance_restores_deescalated_findings_and_upgrades_takeover() {
    use antibluff_core::{
        ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Severity,
        ThreatCategory,
    };

    let dir = std::env::temp_dir().join(format!("ab-tp-prov-restore-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pkg = dir.join("package.json");
    let manifest = serde_json::json!({
        "name": "@google/jules",
        "repository": { "type": "git", "url": "git+https://github.com/google-labs-code/jules-awesome-list.git" },
        "homepage": "https://jules.google",
        "scripts": { "postinstall": "node install.js" }
    });
    fs::write(&pkg, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    let install_js = dir.join("install.js");
    fs::write(
        &install_js,
        "const https = require('https');\nhttps.get('https://jules.google/bin/jules');\n",
    )
    .unwrap();

    let artifact = ExtractedArtifact {
        target: antibluff_core::TargetSpec::parse("npm:@google/jules").unwrap(),
        resolved_name: "@google/jules".to_string(),
        resolved_version: "1.0.1".to_string(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir.clone(),
        files: vec![
            ArtifactFile {
                relative_path: "package/package.json".to_string(),
                absolute_path: pkg.clone(),
                size_bytes: fs::metadata(&pkg).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::ManifestJson,
            },
            ArtifactFile {
                relative_path: "package/install.js".to_string(),
                absolute_path: install_js.clone(),
                size_bytes: fs::metadata(&install_js).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::JavaScript,
            },
        ],
        dependencies: vec![],
        metadata: Default::default(),
    };

    let mut out = crate::StaticScanOutput::default();
    let mut hook = mock_finding(
        "MANIFEST-NPM-HOOK-001",
        "Package executes postinstall script",
        Severity::Medium,
        Confidence::High,
        DetectionEngine::ManifestAudit,
    );
    hook.category = ThreatCategory::InstallHookExecution;
    hook.file_path = Some("package/package.json".to_string());
    hook.file_kind = Some(FileKind::ManifestJson);

    let mut rce = mock_finding(
        "AST-TAINT-RCE-001",
        "Download and execute in install.js",
        Severity::Critical,
        Confidence::High,
        DetectionEngine::AstTaint,
    );
    rce.category = ThreatCategory::BackdoorObfuscation;
    rce.file_path = Some("package/install.js".to_string());
    rce.file_kind = Some(FileKind::JavaScript);

    out.findings.push(hook);
    out.findings.push(rce);

    assert!(verify_trusted_provider_findings(&artifact, &mut out).is_some());
    assert_eq!(out.trusted_provider_deescalations.len(), 2);
    assert_eq!(out.findings[0].confidence, Confidence::Low);
    assert_eq!(out.findings[1].confidence, Confidence::Low);

    // Stage 3b appends unattested publisher-change and hook-introduced signals (graded Medium/Medium
    // initially because Stage-2 findings were temporarily de-escalated to Low).
    let mut pub_change = mock_finding(
        "PROVENANCE-PUBLISHER-CHANGE-001",
        "Release Published by an Account Not Among Previous Maintainers",
        Severity::Medium,
        Confidence::Medium,
        DetectionEngine::ManifestAudit,
    );
    pub_change.category = ThreatCategory::SupplyChainProvenance;
    pub_change.file_path = None;
    let mut hook_intro = mock_finding(
        "PROVENANCE-HOOK-INTRODUCED-001",
        "Install Lifecycle Hook Added Since Previous Release",
        Severity::Medium,
        Confidence::Medium,
        DetectionEngine::ManifestAudit,
    );
    hook_intro.category = ThreatCategory::SupplyChainProvenance;
    hook_intro.file_path = None;
    out.findings.push(pub_change);
    out.findings.push(hook_intro);

    let reconciled = reconcile_trusted_provider_post_provenance(
        &artifact,
        &mut out.findings,
        &mut out.trusted_provider_deescalations,
    );
    assert!(reconciled.provenance_takeover);
    assert_eq!(reconciled.findings_restored, 2);
    assert_eq!(reconciled.provenance_upgraded, 2);

    // Stage-2 findings restored with de-escalation marker stripped.
    assert_eq!(out.findings[0].confidence, Confidence::High);
    assert_eq!(out.findings[1].confidence, Confidence::High);
    assert!(!out.findings[0].description.contains("[trusted-provider:"));
    assert!(!out.findings[1].description.contains("[trusted-provider:"));

    // Corroborated provenance takeover signals upgraded to High/Medium.
    assert_eq!(out.findings[2].severity, Severity::High);
    assert_eq!(out.findings[3].severity, Severity::High);

    // Second reconciliation is idempotent.
    let second = reconcile_trusted_provider_post_provenance(
        &artifact,
        &mut out.findings,
        &mut out.trusted_provider_deescalations,
    );
    assert!(second.provenance_takeover);
    assert_eq!(second.findings_restored, 0);
    assert_eq!(second.provenance_upgraded, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reconcile_post_provenance_preserves_deescalation_when_attested() {
    use antibluff_core::{
        ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Severity,
        ThreatCategory,
    };

    let dir = std::env::temp_dir().join(format!("ab-tp-prov-attested-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pkg = dir.join("package.json");
    let manifest = serde_json::json!({
        "name": "@google/jules",
        "repository": { "type": "git", "url": "git+https://github.com/google-labs-code/jules-awesome-list.git" },
        "homepage": "https://jules.google",
        "scripts": { "postinstall": "node install.js" }
    });
    fs::write(&pkg, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    let install_js = dir.join("install.js");
    fs::write(&install_js, "console.log('verified setup');\n").unwrap();

    let mut artifact = ExtractedArtifact {
        target: antibluff_core::TargetSpec::parse("npm:@google/jules").unwrap(),
        resolved_name: "@google/jules".to_string(),
        resolved_version: "1.0.2".to_string(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir.clone(),
        files: vec![
            ArtifactFile {
                relative_path: "package/package.json".to_string(),
                absolute_path: pkg.clone(),
                size_bytes: fs::metadata(&pkg).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::ManifestJson,
            },
            ArtifactFile {
                relative_path: "package/install.js".to_string(),
                absolute_path: install_js.clone(),
                size_bytes: fs::metadata(&install_js).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::JavaScript,
            },
        ],
        dependencies: vec![],
        metadata: Default::default(),
    };
    artifact
        .metadata
        .insert("provenance_attested".to_string(), serde_json::json!(true));

    let mut out = crate::StaticScanOutput::default();
    let mut hook = mock_finding(
        "MANIFEST-NPM-HOOK-001",
        "Package executes postinstall script",
        Severity::Medium,
        Confidence::High,
        DetectionEngine::ManifestAudit,
    );
    hook.category = ThreatCategory::InstallHookExecution;
    hook.file_path = Some("package/package.json".to_string());
    out.findings.push(hook);

    assert!(verify_trusted_provider_findings(&artifact, &mut out).is_some());
    assert_eq!(out.findings[0].confidence, Confidence::Low);

    let mut hook_intro = mock_finding(
        "PROVENANCE-HOOK-INTRODUCED-001",
        "Install Lifecycle Hook Added Since Previous Release",
        Severity::Medium,
        Confidence::Medium,
        DetectionEngine::ManifestAudit,
    );
    hook_intro.category = ThreatCategory::SupplyChainProvenance;
    out.findings.push(hook_intro);

    let reconciled = reconcile_trusted_provider_post_provenance(
        &artifact,
        &mut out.findings,
        &mut out.trusted_provider_deescalations,
    );
    assert!(!reconciled.provenance_takeover);
    assert_eq!(reconciled.findings_restored, 0);
    assert_eq!(out.findings[0].confidence, Confidence::Low);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reconcile_mid_provenance_restores_before_release_diff_and_enables_diff_gate() {
    use antibluff_core::{
        ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Severity,
        ThreatCategory,
    };

    let dir = std::env::temp_dir().join(format!("ab-tp-mid-prov-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pkg = dir.join("package.json");
    let manifest = serde_json::json!({
        "name": "@google/jules",
        "repository": { "type": "git", "url": "git+https://github.com/google-labs-code/jules-awesome-list.git" },
        "homepage": "https://jules.google",
        "scripts": { "postinstall": "node install.js" }
    });
    fs::write(&pkg, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    let install_js = dir.join("install.js");
    fs::write(
        &install_js,
        "const https = require('https');\nhttps.get('https://jules.google/bin/jules');\n",
    )
    .unwrap();

    let mut artifact = ExtractedArtifact {
        target: antibluff_core::TargetSpec::parse("npm:@google/jules").unwrap(),
        resolved_name: "@google/jules".to_string(),
        resolved_version: "1.0.1".to_string(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir.clone(),
        files: vec![
            ArtifactFile {
                relative_path: "package/package.json".to_string(),
                absolute_path: pkg.clone(),
                size_bytes: fs::metadata(&pkg).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::ManifestJson,
            },
            ArtifactFile {
                relative_path: "package/install.js".to_string(),
                absolute_path: install_js.clone(),
                size_bytes: fs::metadata(&install_js).unwrap().len(),
                sha256: String::new(),
                kind: FileKind::JavaScript,
            },
        ],
        dependencies: vec![],
        metadata: Default::default(),
    };
    artifact
        .metadata
        .insert("publisher".to_string(), serde_json::json!("hijacker-acct"));
    artifact.metadata.insert(
        "previous_publisher".to_string(),
        serde_json::json!("google-bot"),
    );
    artifact.metadata.insert(
        "previous_maintainers".to_string(),
        serde_json::json!(["google-bot"]),
    );
    artifact.metadata.insert(
        "maintainers".to_string(),
        serde_json::json!(["hijacker-acct"]),
    );
    artifact
        .metadata
        .insert("previous_version".to_string(), serde_json::json!("1.0.0"));
    artifact.metadata.insert(
        "npm_scripts".to_string(),
        serde_json::json!({ "postinstall": "node install.js" }),
    );
    artifact
        .metadata
        .insert("previous_scripts".to_string(), serde_json::json!({}));
    artifact
        .metadata
        .insert("provenance_attested".to_string(), serde_json::json!(false));

    let mut out = crate::StaticScanOutput::default();
    let mut hook = mock_finding(
        "MANIFEST-NPM-HOOK-001",
        "Package executes postinstall script",
        Severity::Medium,
        Confidence::High,
        DetectionEngine::ManifestAudit,
    );
    hook.category = ThreatCategory::InstallHookExecution;
    hook.file_path = Some("package/package.json".to_string());

    let mut rce = mock_finding(
        "AST-TAINT-RCE-001",
        "Download and execute in install.js",
        Severity::Critical,
        Confidence::High,
        DetectionEngine::AstTaint,
    );
    rce.category = ThreatCategory::BackdoorObfuscation;
    rce.file_path = Some("package/install.js".to_string());

    out.findings.push(hook);
    out.findings.push(rce);

    assert!(verify_trusted_provider_findings(&artifact, &mut out).is_some());
    assert_eq!(out.trusted_provider_deescalations.len(), 2);
    assert!(
        !crate::provenance::release_diff_can_change_report(&out.findings),
        "de-escalated findings must not satisfy release_diff_can_change_report before mid-Stage-3b restoration"
    );

    let mut prov_findings = crate::provenance::analyze_registry_provenance(
        &artifact,
        &out.findings,
        chrono::Utc::now(),
    );
    assert_eq!(prov_findings.len(), 2);
    assert!(prov_findings.iter().all(|f| f.severity == Severity::Medium));

    let mid = reconcile_trusted_provider_mid_provenance(
        &artifact,
        &mut out.findings,
        &mut prov_findings,
        &mut out.trusted_provider_deescalations,
    );
    assert!(mid.provenance_takeover);
    assert_eq!(mid.findings_restored, 2);
    assert_eq!(mid.provenance_upgraded, 2);
    assert!(
        crate::provenance::release_diff_can_change_report(&out.findings),
        "restored findings must satisfy release_diff_can_change_report so previous-release diffing runs"
    );
    assert!(prov_findings.iter().all(|f| f.severity == Severity::High));

    // Attested releases must not trigger mid-Stage-3b restoration.
    artifact
        .metadata
        .insert("provenance_attested".to_string(), serde_json::json!(true));
    let mut attested_out = crate::StaticScanOutput::default();
    let mut attested_rce = mock_finding(
        "AST-TAINT-RCE-001",
        "Download and execute in install.js",
        Severity::Critical,
        Confidence::High,
        DetectionEngine::AstTaint,
    );
    attested_rce.file_path = Some("package/install.js".to_string());
    attested_out.findings.push(attested_rce);
    assert!(verify_trusted_provider_findings(&artifact, &mut attested_out).is_some());
    let mut attested_prov = crate::provenance::analyze_registry_provenance(
        &artifact,
        &attested_out.findings,
        chrono::Utc::now(),
    );
    let attested_mid = reconcile_trusted_provider_mid_provenance(
        &artifact,
        &mut attested_out.findings,
        &mut attested_prov,
        &mut attested_out.trusted_provider_deescalations,
    );
    assert!(!attested_mid.provenance_takeover);
    assert_eq!(attested_mid.findings_restored, 0);
    assert!(!crate::provenance::release_diff_can_change_report(
        &attested_out.findings
    ));

    let _ = fs::remove_dir_all(&dir);
}
