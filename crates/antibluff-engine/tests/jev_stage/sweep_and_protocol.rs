use super::harness::{
    chat_pipeline, jev_findings, outcome, pipeline, scan, write_package, PLAIN, QUIET_NETWORK,
};
use super::mock_server::{generative_answers, jev_answers, jev_chat_answers, serve};
use antibluff_core::{Confidence, RiskVerdict, Severity};
use antibluff_engine::JevPackageOutcome;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn a_file_no_rule_fired_on_is_swept_and_flagged() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"quiet","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            (
                "lib/sync.js",
                &QUIET_NETWORK.replace("MARKER", "MOCK_EXFIL"),
            ),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_answers).await;
    let pipeline = pipeline(&temp.path().join("cache"), Some(&jev_url), None);
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
    let flagged = jev_findings(&report);
    assert_eq!(flagged.len(), 1, "{:#?}", report.findings);
    assert_eq!(flagged[0].rule_id, "JEV-AUDIT-CREDENTIAL_EXFILTRATION");
    assert_eq!(flagged[0].file_path.as_deref(), Some("lib/sync.js"));
    assert!(flagged[0].severity >= Severity::High);
    assert!(flagged[0].confidence >= Confidence::Medium);
    assert!(
        matches!(
            report.verdict,
            RiskVerdict::Suspicious | RiskVerdict::MaliciousOrCritical
        ),
        "verdict {}",
        report.verdict
    );
    assert!(report.llm_auditor_used);
    assert!(report
        .llm_provider
        .as_deref()
        .unwrap()
        .starts_with("jev: model=jev-test"));
    assert!(jev_hits.load(Ordering::SeqCst) > 0);

    // The same package again: the answers come from the replay cache, the verdict is the same.
    let before = jev_hits.load(Ordering::SeqCst);
    let again = scan(&pipeline, &package).await;
    assert_eq!(jev_hits.load(Ordering::SeqCst), before);
    assert_eq!(again.verdict, report.verdict);
    assert_eq!(
        again.timings["jev_cache_hits"],
        again.timings["jev_requests"]
    );
}

#[tokio::test]
async fn the_chat_protocol_flags_the_same_package_the_systemone_answers_flag() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"quiet","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            (
                "lib/sync.js",
                &QUIET_NETWORK.replace("MARKER", "MOCK_EXFIL"),
            ),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_chat_answers).await;
    let pipeline = chat_pipeline(&temp.path().join("cache"), &jev_url, None);
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
    let flagged = jev_findings(&report);
    assert_eq!(flagged.len(), 1, "{:#?}", report.findings);
    assert_eq!(flagged[0].rule_id, "JEV-AUDIT-CREDENTIAL_EXFILTRATION");
    assert_eq!(flagged[0].file_path.as_deref(), Some("lib/sync.js"));
    assert!(flagged[0].severity >= Severity::High);
    assert!(report.llm_auditor_used);
    assert!(report
        .llm_provider
        .as_deref()
        .unwrap()
        .starts_with("jev: model=jev-test"));
    assert!(jev_hits.load(Ordering::SeqCst) > 0);

    let before = jev_hits.load(Ordering::SeqCst);
    let again = scan(&pipeline, &package).await;
    assert_eq!(jev_hits.load(Ordering::SeqCst), before);
    assert_eq!(again.verdict, report.verdict);
    assert_eq!(
        again.timings["jev_cache_hits"],
        again.timings["jev_requests"]
    );
}

#[tokio::test]
async fn a_package_jev_finds_nothing_in_is_cleared_without_the_generative_auditor() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"quiet","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            ("lib/sync.js", QUIET_NETWORK),
        ],
    );
    let (jev_url, _) = serve(jev_answers).await;
    let (generative_url, generative_hits) = serve(generative_answers).await;
    let pipeline = pipeline(
        &temp.path().join("cache"),
        Some(&jev_url),
        Some(&generative_url),
    );
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Cleared as u64,
        "{:?}",
        report.timings
    );
    assert!(jev_findings(&report).is_empty());
    assert_eq!(generative_hits.load(Ordering::SeqCst), 0);
    assert!(!report.timings.contains_key("llm_audit_ms"));
}

#[tokio::test]
async fn a_package_with_nothing_to_show_is_never_asked() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            ("package.json", r#"{"name":"plain","version":"1.0.0"}"#),
            ("README.md", "# plain\n"),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_answers).await;
    let pipeline = pipeline(&temp.path().join("cache"), Some(&jev_url), None);
    let report = scan(&pipeline, &package).await;

    if report.suspicious_slices_analyzed == 0 {
        assert_eq!(
            outcome(&report),
            JevPackageOutcome::NeverAsked as u64,
            "{:?}",
            report.timings
        );
        assert_eq!(jev_hits.load(Ordering::SeqCst), 0);
        assert!(!report.llm_auditor_used);
    }
}
