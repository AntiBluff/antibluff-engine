use super::{at, finding};
use crate::models::*;

#[test]
fn file_roles_follow_generic_conventions() {
    use FileRole::*;
    assert_eq!(
        classify_file_role(
            "package/coverage/lcov-report/prettify.js",
            FileKind::JavaScript,
            true
        ),
        TestOrFixture
    );
    assert_eq!(
        classify_file_role("pkg/htmlcov/coverage_html.js", FileKind::JavaScript, true),
        TestOrFixture
    );
    assert_eq!(
        classify_file_role("package/scripts/postinstall.js", FileKind::JavaScript, true),
        InstallHook
    );
    assert_eq!(
        classify_file_role("pkg/setup.py", FileKind::Python, true),
        InstallHook
    );
    assert_eq!(
        classify_file_role("package/scripts/publish.js", FileKind::JavaScript, true),
        DevOrReleaseTooling
    );
    assert_eq!(
        classify_file_role("sdist/pkg/tools/convert_weights.py", FileKind::Python, true),
        DevOrReleaseTooling
    );
    assert_eq!(
        classify_file_role("sdist/pkg/contrib/make.sh", FileKind::Shell, true),
        DevOrReleaseTooling
    );
    assert_eq!(
        classify_file_role("package/vendor/lodash.js", FileKind::JavaScript, true),
        VendoredDependency
    );
    assert_eq!(
        classify_file_role("package/test/fixtures/evil.js", FileKind::JavaScript, true),
        TestOrFixture
    );
    assert_eq!(
        classify_file_role("package/lib/index.js", FileKind::JavaScript, true),
        RuntimeCode
    );
    assert_eq!(
        classify_file_role("pkg/_util/helpers.py", FileKind::Python, true),
        RuntimeCode
    );
    // Shared test-support helper modules shipped by large scientific libraries
    // (`skimage/_shared/testing.py`, `pandas/testing.py`) are test fixtures.
    assert_eq!(
        classify_file_role("wheel/skimage/_shared/testing.py", FileKind::Python, true),
        TestOrFixture
    );
    assert_eq!(
        classify_file_role("pandas/testing.py", FileKind::Python, true),
        TestOrFixture
    );
    // A tiny package whose only module lives under test/ is still runtime code
    assert_eq!(
        classify_file_role("test/hello.py", FileKind::Python, false),
        RuntimeCode
    );
    // CI pipeline definitions are repository tooling, never consumer-executed
    assert_eq!(
        classify_file_role("package/.gitlab-ci.yml", FileKind::Other, true),
        DevOrReleaseTooling
    );
    assert_eq!(
        classify_file_role(
            "package/.github/workflows/release.yml",
            FileKind::Other,
            true
        ),
        DevOrReleaseTooling
    );
    assert_eq!(
        classify_file_role("package/Jenkinsfile", FileKind::Other, false),
        DevOrReleaseTooling
    );
    assert!(DevOrReleaseTooling.is_non_delivery());
    assert!(!InstallHook.is_non_delivery());
}

#[test]
fn llm_restating_a_manifest_finding_is_not_a_second_class() {
    let fs = vec![
        at(
            finding(
                "MANIFEST-NPM-PHANTOM-DEP-001",
                "Newly Injected Unreferenced Runtime Dependency ('x': '^1')",
                Severity::High,
                Confidence::Medium,
                ThreatCategory::InstallHookExecution,
            ),
            "package/package.json",
            12,
            12,
            DetectionEngine::ManifestAudit,
        ),
        at(
            finding(
                "LLM-AUDIT-BACKDOOR_OBFUSCATION",
                "Unreferenced runtime dependency injection",
                Severity::High,
                Confidence::High,
                ThreatCategory::BackdoorObfuscation,
            ),
            "package/package.json",
            12,
            12,
            DetectionEngine::LlmSemanticAuditor,
        ),
    ];
    assert_eq!(
        evidence_class_in_context(&fs[1], &fs),
        EvidenceClass::ManifestAnomaly
    );
    let (_s, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_ne!(verdict, RiskVerdict::MaliciousOrCritical);
}

#[test]
fn llm_confirmation_inherits_class_unless_high_confidence_on_code() {
    let static_rce = at(
        finding(
            "AST-TAINT-RCE-001",
            "rce",
            Severity::High,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
        ),
        "package/lib/index.js",
        10,
        40,
        DetectionEngine::AstTaint,
    );
    let llm_medium = at(
        finding(
            "LLM-AUDIT-REMOTE_CONTROL_C2",
            "c2",
            Severity::High,
            Confidence::Medium,
            ThreatCategory::RemoteControlC2,
        ),
        "package/lib/index.js",
        20,
        30,
        DetectionEngine::LlmSemanticAuditor,
    );
    let fs = vec![static_rce.clone(), llm_medium];
    assert_eq!(
        evidence_class_in_context(&fs[1], &fs),
        EvidenceClass::CodeExecution
    );
    assert_eq!(
        ScanReport::compute_score_and_verdict(&fs).1,
        RiskVerdict::Suspicious
    );

    let llm_high = at(
        finding(
            "LLM-AUDIT-REMOTE_CONTROL_C2",
            "c2",
            Severity::High,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
        ),
        "package/lib/index.js",
        20,
        30,
        DetectionEngine::LlmSemanticAuditor,
    );
    let fs = vec![static_rce, llm_high];
    assert_eq!(
        evidence_class_in_context(&fs[1], &fs),
        EvidenceClass::LlmVerified
    );
    assert_eq!(
        ScanReport::compute_score_and_verdict(&fs).1,
        RiskVerdict::MaliciousOrCritical
    );
}

#[test]
fn extensionless_script_is_not_treated_as_native_binary() {
    let mut script_yara = at(
        finding(
            "YARA-C2-001",
            "c2",
            Severity::High,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
        ),
        "bin/my-cli",
        1,
        1,
        DetectionEngine::YaraSignature,
    );
    assert_eq!(evidence_class(&script_yara), EvidenceClass::CodeExecution);
    script_yara.file_kind = Some(FileKind::Shell);
    assert_eq!(evidence_class(&script_yara), EvidenceClass::CodeExecution);

    let mut native_yara = script_yara.clone();
    native_yara.file_kind = Some(FileKind::NativeElf);
    assert_eq!(
        evidence_class(&native_yara),
        EvidenceClass::BinaryCapability
    );
}

#[test]
fn comfyui_env_mutation_classifies_as_manifest_anomaly_and_stays_low_risk() {
    let findings = vec![
        at(
            finding(
                "COMFYUI-NODE-ENV-MUTATION-001",
                "ComfyUI Custom Node Prepends to Global sys.path",
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::DangerousPermission,
            ),
            "__init__.py",
            3,
            3,
            DetectionEngine::ManifestAudit,
        ),
        at(
            finding(
                "COMFYUI-NODE-ENV-MUTATION-001",
                "ComfyUI Custom Node Overrides sys.modules Registry",
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::DangerousPermission,
            ),
            "__init__.py",
            5,
            5,
            DetectionEngine::ManifestAudit,
        ),
        at(
            finding(
                "COMFYUI-NODE-ENV-MUTATION-001",
                "ComfyUI Custom Node Monkey-Patches Core ComfyUI Module",
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::DangerousPermission,
            ),
            "patch.py",
            10,
            10,
            DetectionEngine::ManifestAudit,
        ),
    ];
    for f in &findings {
        assert_eq!(evidence_class(f), EvidenceClass::ManifestAnomaly);
    }
    let (score, verdict) = ScanReport::compute_score_and_verdict(&findings);
    assert_eq!(verdict, RiskVerdict::LowRisk);
    assert!(score > 0 && score < 35, "score={score}");
}

#[test]
fn comfyui_web_exec_and_exfil_classify_as_two_distinct_classes() {
    let exec_finding = at(
        finding(
            "COMFYUI-NODE-WEB-EXEC-001",
            "ComfyUI Frontend Extension Injects Remote <script> Tag",
            Severity::High,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
        ),
        "web/loader.js",
        7,
        7,
        DetectionEngine::ManifestAudit,
    );
    let exfil_finding = at(
        finding(
            "COMFYUI-NODE-WEB-EXFIL-001",
            "ComfyUI Frontend Extension Sends Browser Storage/Secrets to External Origin",
            Severity::High,
            Confidence::High,
            ThreatCategory::CredentialExfiltration,
        ),
        "web/stealer.js",
        12,
        12,
        DetectionEngine::ManifestAudit,
    );
    assert_eq!(evidence_class(&exec_finding), EvidenceClass::CodeExecution);
    assert_eq!(
        evidence_class(&exfil_finding),
        EvidenceClass::CredentialExfiltration
    );
    let (score, verdict) = ScanReport::compute_score_and_verdict(&[exec_finding, exfil_finding]);
    assert_eq!(
        verdict,
        RiskVerdict::MaliciousOrCritical,
        "web exec + web exfil should form two distinct evidence classes and escalate to MaliciousOrCritical (score={score})"
    );
}

#[test]
fn claude_hook_and_wildcard_permission_classify_as_two_distinct_classes() {
    let hook_finding = at(
        finding(
            "MANIFEST-CLAUDE-HOOK-001",
            "Claude Code 'SessionStart' Hook Runs Downloaded, Decoded, or Reverse-Shell Payload",
            Severity::Critical,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
        ),
        ".claude/settings.json",
        6,
        6,
        DetectionEngine::ManifestAudit,
    );
    let perm_finding = at(
        finding(
            "MANIFEST-CLAUDE-HOOK-001",
            "Claude Code Settings Grants Unrestricted Wildcard Shell Permission",
            Severity::High,
            Confidence::High,
            ThreatCategory::DangerousPermission,
        ),
        ".claude/settings.json",
        15,
        15,
        DetectionEngine::ManifestAudit,
    );
    assert_eq!(evidence_class(&hook_finding), EvidenceClass::InstallHook);
    assert_eq!(
        evidence_class(&perm_finding),
        EvidenceClass::ManifestAnomaly
    );
    let (score, verdict) = ScanReport::compute_score_and_verdict(&[hook_finding, perm_finding]);
    assert_eq!(
        verdict,
        RiskVerdict::MaliciousOrCritical,
        "lifecycle hook + wildcard permission should form two distinct classes (score={score})"
    );
}
