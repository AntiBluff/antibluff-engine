use super::*;

#[test]
fn a_long_standing_credential_finding_is_lowered_only_when_marked_and_jev_is_unalarmed() {
    let mut marked = finding(
        "AST-TAINT-EXFIL-001",
        DetectionEngine::AstTaint,
        Severity::High,
        Confidence::Medium,
    );
    marked.category = ThreatCategory::CredentialExfiltration;
    marked.file_path = Some("lib/api.py".into());
    marked.description = format!(
        "token sent to the API {}2.0.0 (published >30 days ago)]",
        antibluff_static::provenance::UNCHANGED_CREDENTIAL_MARK
    );
    let mut unmarked = marked.clone();
    unmarked.description = "token sent to the API".into();
    let mut already_low = marked.clone();
    already_low.confidence = Confidence::Low;
    let mut findings = vec![unmarked, marked, already_low];
    assert_eq!(unchanged_credential_findings(&findings), vec![1]);

    let verdict = |broad: Option<f64>, failed: usize| UnitVerdict {
        outcome: Outcome::Uncertain,
        parts: 1,
        parts_sent: 1,
        failed_requests: failed,
        max_broad: broad,
        max_behaviour: Some(0.9),
        suspect_code: None,
    };
    let round = |verdicts: Vec<UnitVerdict>| RoundResult {
        verdicts,
        ..RoundResult::default()
    };
    let units = vec![unit(), unit()];
    assert!(round_is_unalarmed(
        &units,
        &round(vec![verdict(Some(0.3), 0), verdict(Some(0.05), 0)])
    ));
    assert!(!round_is_unalarmed(
        &units,
        &round(vec![verdict(Some(0.31), 0), verdict(Some(0.05), 0)])
    ));
    assert!(!round_is_unalarmed(
        &units,
        &round(vec![verdict(Some(0.1), 1), verdict(Some(0.05), 0)])
    ));
    assert!(!round_is_unalarmed(
        &units,
        &round(vec![verdict(None, 0), verdict(Some(0.05), 0)])
    ));
    assert!(!round_is_unalarmed(
        &units,
        &round(vec![verdict(Some(0.1), 0)])
    ));
    assert!(round_is_unalarmed(&[], &RoundResult::default()));

    assert!(blocks(&findings));
    apply_unchanged_credentials(&mut findings, &[1]);
    assert_eq!(findings[1].confidence, Confidence::Low);
    assert!(findings[1]
        .description
        .ends_with(UNCHANGED_CREDENTIAL_LOWERED_MARK));
    assert_eq!(findings[0].confidence, Confidence::Medium);
}

#[test]
fn overruling_lowers_the_finding_and_what_stood_only_next_to_it() {
    let mut taint = finding(
        "AST-TAINT-RCE-001",
        DetectionEngine::AstTaint,
        Severity::High,
        Confidence::Medium,
    );
    taint.file_path = Some("lib/a.js".into());
    let diff = finding(
        "PROVENANCE-NEW-INDICATOR-001",
        DetectionEngine::ManifestAudit,
        Severity::High,
        Confidence::High,
    );
    let mut findings = vec![hook(Confidence::High), taint, diff];
    assert!(blocks(&findings));

    apply_overrules(&mut findings, &[1]);
    assert_eq!(findings[0].confidence, Confidence::High);
    assert_eq!(findings[1].confidence, Confidence::Low);
    assert!(findings[1].description.ends_with(OVERRULED_MARK));
    assert_eq!(findings[2].confidence, Confidence::Low);
    assert!(!blocks(&findings));

    let before = findings.clone();
    apply_overrules(&mut findings, &[1, 9]);
    assert_eq!(
        findings
            .iter()
            .map(|f| f.description.clone())
            .collect::<Vec<_>>(),
        before
            .iter()
            .map(|f| f.description.clone())
            .collect::<Vec<_>>()
    );
}
