use super::fixtures::{
    write_package, CLEAN_PACKAGE_FILES, CRED_PACKAGE_FILES, MIXED_PACKAGE_FILES,
};
use super::harness::{
    agent_finding, agent_pipeline, finish_response, scan, scripted_endpoint, serve,
    tool_call_response,
};
use antibluff_core::{Confidence, RiskVerdict};
use serde_json::json;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn malicious_verdict_appends_agent_findings_and_blocks() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CRED_PACKAGE_FILES);
    let (url, hits) = serve(scripted_endpoint(vec![
        tool_call_response(
            "c1",
            "read_file",
            &json!({"path": "b.js", "start_line": 1, "end_line": 6}),
        ),
        finish_response(
            "malicious",
            &[agent_finding("credential_exfiltration", "b.js")],
        ),
    ]))
    .await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert_eq!(
        report
            .timings
            .get("agent_referral")
            .copied()
            .unwrap_or_default(),
        1,
        "the heuristic finding referred the package"
    );
    let agent_findings: Vec<&antibluff_core::Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("AGENT-AUDIT-"))
        .collect();
    assert!(
        !agent_findings.is_empty(),
        "the conviction is in the report"
    );
    assert!(
        agent_findings
            .iter()
            .all(|f| f.severity >= antibluff_core::Severity::High
                && f.confidence >= Confidence::Medium),
        "a conviction lands at blocking strength"
    );
    assert!(
        matches!(
            report.verdict,
            RiskVerdict::Suspicious | RiskVerdict::MaliciousOrCritical
        ),
        "a convicted package blocks, got {:?}",
        report.verdict
    );
    assert_eq!(
        report.timings.get("agent_outcome_code").copied(),
        Some(3),
        "outcome code 3 = flagged"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2, "one round per response");
    let usage = report.usage.as_ref().expect("usage record present");
    let agent = usage.agent.as_ref().expect("agent spend recorded");
    assert_eq!(agent.model, "agent-test");
    assert!(agent.input_tokens > 0, "live requests are billed");
    assert!(report.llm_auditor_used);
}

#[tokio::test]
async fn benign_verdict_clears_heuristics_but_never_hard_invariants() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), MIXED_PACKAGE_FILES);
    let (url, _hits) = serve(scripted_endpoint(vec![
        tool_call_response(
            "c1",
            "read_file",
            &json!({"path": "b.js", "start_line": 1, "end_line": 6}),
        ),
        finish_response("benign", &[]),
    ]))
    .await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert_eq!(
        report.timings.get("agent_outcome_code").copied(),
        Some(1),
        "outcome code 1 = cleared"
    );
    let rev = report
        .findings
        .iter()
        .find(|f| f.rule_id == "YARA-REV-001")
        .expect("the hard invariant is kept, never deleted");
    assert_eq!(rev.confidence, Confidence::High);
    assert!(!rev.description.contains("[agent:"));
    assert_eq!(report.verdict, RiskVerdict::MaliciousOrCritical);
    let cred = report
        .findings
        .iter()
        .find(|f| f.rule_id == "YARA-CRED-001")
        .expect("the heuristic is kept, only lowered");
    assert_eq!(cred.confidence, Confidence::Low);
    assert!(cred.description.contains("[agent:"));
}

#[tokio::test]
async fn clean_package_is_not_referred_and_never_asked() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CLEAN_PACKAGE_FILES);
    let (url, hits) = serve(scripted_endpoint(vec![finish_response("malicious", &[])])).await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert_eq!(hits.load(Ordering::SeqCst), 0, "the agent is never asked");
    assert_eq!(
        report
            .timings
            .get("agent_referral")
            .copied()
            .unwrap_or_default(),
        0,
        "the gate records the skip"
    );
    assert_eq!(report.verdict, RiskVerdict::Clean);
    assert!(report.usage.as_ref().unwrap().agent.is_none());
    assert!(!report.llm_auditor_used);
}

#[tokio::test]
async fn premature_benign_clear_without_reading_flagged_file_is_rejected() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CRED_PACKAGE_FILES);
    let (url, _hits) = serve(scripted_endpoint(vec![finish_response("benign", &[])])).await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert_eq!(
        report.timings.get("agent_outcome_code").copied(),
        Some(2),
        "premature zero-tool clear must degrade to Uncertain (2)"
    );
    let cred = report
        .findings
        .iter()
        .find(|f| f.rule_id == "YARA-CRED-001")
        .expect("static finding kept at full strength");
    assert_eq!(cred.confidence, Confidence::High);
}
