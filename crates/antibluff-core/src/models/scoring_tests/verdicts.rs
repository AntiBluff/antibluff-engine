use super::finding;
use crate::models::*;

#[test]
fn single_class_critical_caps_at_suspicious() {
    let fs: Vec<Finding> = (0..13)
        .map(|_| {
            finding(
                "AST-TAINT-RCE-001",
                "Decoded Payload ... Execution Sink",
                Severity::Critical,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
            )
        })
        .collect();
    let (_score, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::Suspicious);
}

#[test]
fn two_classes_make_malicious() {
    let fs = vec![
        finding(
            "AST-TAINT-RCE-001",
            "rce",
            Severity::Critical,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
        ),
        finding(
            "MANIFEST-NPM-HOOK-001",
            "hook",
            Severity::High,
            Confidence::High,
            ThreatCategory::InstallHookExecution,
        ),
    ];
    let (_s, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::MaliciousOrCritical);
}

#[test]
fn hard_invariant_alone_is_malicious() {
    let fs = vec![finding(
        "YARA-REV-001",
        "revshell",
        Severity::Critical,
        Confidence::High,
        ThreatCategory::ReverseShell,
    )];
    let (_s, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::MaliciousOrCritical);
}

#[test]
fn a_signature_capped_for_its_file_role_is_not_conclusive() {
    // The same signature in a CI script: the static stage capped it at Medium/Medium.
    let capped = finding(
        "YARA-REV-001",
        "revshell",
        Severity::Medium,
        Confidence::Medium,
        ThreatCategory::ReverseShell,
    );
    assert!(!is_hard_invariant(&capped));
    let (_s, verdict) = ScanReport::compute_score_and_verdict(&[capped]);
    assert_eq!(verdict, RiskVerdict::LowRisk);
}

#[test]
fn low_confidence_vetoed_findings_do_not_count_as_strong() {
    let fs = vec![
        finding(
            "AST-TAINT-RCE-001",
            "rce",
            Severity::Critical,
            Confidence::Low,
            ThreatCategory::RemoteControlC2,
        ),
        finding(
            "MANIFEST-NPM-HOOK-001",
            "hook",
            Severity::High,
            Confidence::Low,
            ThreatCategory::InstallHookExecution,
        ),
    ];
    let (score, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::Clean);
    assert_eq!(score, 0);
}

#[test]
fn pure_vulnerabilities_cap_at_low_risk() {
    let fs = vec![
        finding(
            "OSV-CVE-2024-1",
            "cve",
            Severity::Critical,
            Confidence::High,
            ThreatCategory::KnownCve,
        ),
        finding(
            "AST-ZERODAY-SINK-001",
            "zd",
            Severity::High,
            Confidence::High,
            ThreatCategory::ZeroDayVulnerability,
        ),
    ];
    let (score, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::LowRisk);
    assert!(score <= 30);
}

#[test]
fn mal_advisory_is_hard_invariant() {
    let fs = vec![finding(
        "OSV-MAL-2024-1",
        "mal",
        Severity::Critical,
        Confidence::High,
        ThreatCategory::MaliciousAdvisory,
    )];
    let (_s, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::MaliciousOrCritical);
}
