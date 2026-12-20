use super::finding;
use crate::models::*;

#[test]
fn single_medium_finding_is_low_risk_but_one_strong_finding_is_review() {
    // Build-artifact co-occurrence and role-capped findings are emitted at Medium/Medium
    // (13 pts): context, not review.
    let fs = vec![finding(
        "AST-TAINT-EXFIL-001",
        "env -> fetch co-occurrence in dist",
        Severity::Medium,
        Confidence::Medium,
        ThreatCategory::CredentialExfiltration,
    )];
    let (score, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::LowRisk);
    assert!(score <= 34);

    // One High/Medium finding in hand-written code (26 pts) is enough for SUSPICIOUS: this
    // is where most single-rule malware lands (bench-gated, see docs/README.md section 4).
    let one = vec![finding(
        "AST-TAINT-EXFIL-001",
        "env -> fetch co-occurrence",
        Severity::High,
        Confidence::Medium,
        ThreatCategory::CredentialExfiltration,
    )];
    assert_eq!(
        ScanReport::compute_score_and_verdict(&one).1,
        RiskVerdict::Suspicious
    );

    // Two of them in the same class (52 pts) still do; so does a single Critical/Medium (45).
    let two = vec![
        finding(
            "AST-TAINT-EXFIL-001",
            "a",
            Severity::High,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
        ),
        finding(
            "AST-TAINT-EXFIL-001",
            "b",
            Severity::High,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
        ),
    ];
    assert_eq!(
        ScanReport::compute_score_and_verdict(&two).1,
        RiskVerdict::Suspicious
    );
    let crit = vec![finding(
        "AST-TAINT-RCE-001",
        "c",
        Severity::Critical,
        Confidence::Medium,
        ThreatCategory::RemoteControlC2,
    )];
    assert_eq!(
        ScanReport::compute_score_and_verdict(&crit).1,
        RiskVerdict::Suspicious
    );
    // A High-confidence strong finding alone is still SUSPICIOUS.
    let hi = vec![finding(
        "AST-TAINT-RCE-001",
        "d",
        Severity::High,
        Confidence::High,
        ThreatCategory::RemoteControlC2,
    )];
    assert_eq!(
        ScanReport::compute_score_and_verdict(&hi).1,
        RiskVerdict::Suspicious
    );
}

#[test]
fn cves_stay_capped_without_confident_behaviour() {
    let mut fs = vec![
        finding(
            "OSV-GHSA-1",
            "GHSA-1 in next (direct target)",
            Severity::High,
            Confidence::High,
            ThreatCategory::KnownCve,
        ),
        finding(
            "OSV-GHSA-2",
            "GHSA-2 in postcss (bundled/declared dependency)",
            Severity::High,
            Confidence::High,
            ThreatCategory::KnownCve,
        ),
        finding(
            "OSV-GHSA-3",
            "GHSA-3 in zod (bundled/declared dependency)",
            Severity::High,
            Confidence::High,
            ThreatCategory::KnownCve,
        ),
        finding(
            "AST-TAINT-EXFIL-001",
            "env -> fetch co-occurrence in dist",
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
        ),
    ];
    let (score, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::LowRisk);
    assert!(score <= 34, "score {}", score);

    // A High-confidence behavioural finding unlocks the full CVE weight.
    fs[3].severity = Severity::High;
    fs[3].confidence = Confidence::High;
    let (score, verdict) = ScanReport::compute_score_and_verdict(&fs);
    assert_eq!(verdict, RiskVerdict::Suspicious);
    assert!(score > 34);
}
