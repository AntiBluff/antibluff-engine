use super::clearing::{apply_agent_clear, clearable_heuristic_indexes, AGENT_CLEARED_MARK};
use super::verdict::{agent_referral, apply_agent_context_caps};
use antibluff_core::{
    Confidence, DetectionEngine, Ecosystem, ExtractedArtifact, Finding, Severity, TargetSpec,
    ThreatCategory,
};

mod gate_and_referral_tests;
mod skill_tests;

pub(super) fn finding(rule_id: &str, category: ThreatCategory, engine: DetectionEngine) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        title: rule_id.to_string(),
        description: String::new(),
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        category,
        engine,
        file_path: None,
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: Vec::new(),
        cwe_ids: Vec::new(),
        remediation: None,
    }
}

#[test]
fn referral_fires_on_any_non_cve_finding() {
    assert!(!agent_referral(&[]));
    let cve_only = vec![finding(
        "OSV-GHSA-1234",
        ThreatCategory::KnownCve,
        DetectionEngine::OsvCve,
    )];
    assert!(!agent_referral(&cve_only));
    let osv_incomplete = finding(
        "OSV-SCAN-INCOMPLETE-001",
        ThreatCategory::KnownCve,
        DetectionEngine::OsvCve,
    );
    assert!(!agent_referral(&[osv_incomplete]));
    let mut low_context = finding(
        "MANIFEST-HOLLOW-PKG-001",
        ThreatCategory::DangerousPermission,
        DetectionEngine::ManifestAudit,
    );
    low_context.severity = Severity::Medium;
    low_context.confidence = Confidence::Low;
    assert!(agent_referral(
        &cve_only
            .iter()
            .cloned()
            .chain([low_context])
            .collect::<Vec<_>>()
    ));
}

#[test]
fn benign_clear_lowers_heuristics_not_facts() {
    let mut hard = finding(
        "YARA-REV-001",
        ThreatCategory::ReverseShell,
        DetectionEngine::YaraSignature,
    );
    hard.severity = Severity::Critical;
    hard.confidence = Confidence::High;
    let advisory = finding(
        "OSV-MAL-1",
        ThreatCategory::MaliciousAdvisory,
        DetectionEngine::OsvCve,
    );
    let mut heuristic = finding(
        "AST-TAINT-RCE-001",
        ThreatCategory::RemoteControlC2,
        DetectionEngine::AstTaint,
    );
    heuristic.severity = Severity::High;
    heuristic.confidence = Confidence::Medium;
    let provenance = finding(
        "PROVENANCE-NEW-PACKAGE-001",
        ThreatCategory::SupplyChainProvenance,
        DetectionEngine::ManifestAudit,
    );
    let mut findings = vec![hard.clone(), advisory, heuristic, provenance];
    let indexes = clearable_heuristic_indexes(&findings);
    assert_eq!(indexes, vec![2, 3]);
    apply_agent_clear(&mut findings, &indexes);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].confidence, Confidence::High);
    assert!(findings[2].description.contains(AGENT_CLEARED_MARK));
    assert_eq!(findings[2].confidence, Confidence::Low);
    assert_eq!(findings[3].confidence, Confidence::Low);
    assert_eq!(findings[1].confidence, Confidence::Medium);
}

#[test]
fn benign_clear_never_lowers_hollow_or_identity_shapes() {
    let mut hollow = finding(
        "MANIFEST-HOLLOW-PKG-001",
        ThreatCategory::DangerousPermission,
        DetectionEngine::ManifestAudit,
    );
    hollow.severity = Severity::High;
    hollow.confidence = Confidence::High;
    let mut identity = finding(
        "MANIFEST-IDENTITY-MISMATCH-001",
        ThreatCategory::DangerousPermission,
        DetectionEngine::ManifestAudit,
    );
    identity.severity = Severity::High;
    identity.confidence = Confidence::Medium;
    let mut heuristic = finding(
        "YARA-CRED-001",
        ThreatCategory::CredentialExfiltration,
        DetectionEngine::YaraSignature,
    );
    heuristic.severity = Severity::High;
    heuristic.confidence = Confidence::High;
    let mut findings = vec![hollow, identity, heuristic];
    let indexes = clearable_heuristic_indexes(&findings);
    assert_eq!(
        indexes,
        vec![2],
        "only the behavioural heuristic is clearable"
    );
    apply_agent_clear(&mut findings, &indexes);
    assert_eq!(findings[0].confidence, Confidence::High, "hollow stays");
    assert_eq!(findings[1].confidence, Confidence::Medium, "identity stays");
    assert_eq!(findings[2].confidence, Confidence::Low, "heuristic lowered");
}

#[test]
fn vendored_agent_finding_is_lowered_without_static_evidence() {
    let mut agent = finding(
        "AGENT-AUDIT-CREDENTIAL_EXFILTRATION",
        ThreatCategory::CredentialExfiltration,
        DetectionEngine::LlmSemanticAuditor,
    );
    agent.file_path = Some("node_modules/dep/index.js".to_string());
    agent.severity = Severity::High;
    agent.confidence = Confidence::High;
    let mut artifact = ExtractedArtifact {
        target: TargetSpec {
            raw_input: "npm:test".to_string(),
            ecosystem: Ecosystem::Npm,
            name: "test".to_string(),
            version: None,
            source_url: None,
            local_path: None,
        },
        resolved_name: "test".to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: Vec::new(),
        archive_sha256: String::new(),
        extract_dir: std::env::temp_dir(),
        files: Vec::new(),
        dependencies: Vec::new(),
        metadata: Default::default(),
    };
    artifact.metadata.insert(
        "repository_url".to_string(),
        serde_json::json!("https://github.com/test/test"),
    );
    let mut findings = vec![agent];
    apply_agent_context_caps(&mut findings, Ecosystem::Npm, &artifact, &[]);
    assert_eq!(findings[0].confidence, Confidence::Low);
    assert!(findings[0].description.contains("vendored"));
}
