use super::fixtures::{write_package, CRED_PACKAGE_FILES};
use super::harness::{
    agent_finding, agent_pipeline, finish_response, scan, scripted_endpoint, serve,
    tool_call_response,
};
use antibluff_core::{Confidence, RiskVerdict};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Mutex;

#[tokio::test]
async fn broken_endpoint_leaves_static_findings_at_full_strength() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CRED_PACKAGE_FILES);
    let (url, _hits) = serve(|_request| (500, json!({"error": "mock outage"}))).await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "AGENT-AUDIT-INCOMPLETE-001"),
        "an unresolved loop leaves the non-scoring marker"
    );
    let cred = report
        .findings
        .iter()
        .find(|f| f.rule_id == "YARA-CRED-001")
        .expect("static finding kept");
    assert_eq!(cred.confidence, Confidence::High);
    assert!(
        matches!(
            report.verdict,
            RiskVerdict::Suspicious | RiskVerdict::MaliciousOrCritical
        ),
        "the static verdict stands at full strength"
    );
    assert_eq!(
        report.timings.get("agent_outcome_code").copied(),
        Some(2),
        "outcome code 2 = uncertain/incomplete"
    );
}

#[tokio::test]
async fn plain_text_verdict_without_tool_call_is_parsed() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CRED_PACKAGE_FILES);
    let content = json!({
        "verdict": "benign",
        "summary": "the fetch targets the package's own upload service",
        "investigated_files": ["b.js"],
        "findings": []
    })
    .to_string();
    let (url, _hits) = serve(scripted_endpoint(vec![
        tool_call_response(
            "c1",
            "read_file",
            &json!({"path": "b.js", "start_line": 1, "end_line": 6}),
        ),
        json!({
            "choices": [{"message": {"role": "assistant", "content": content}}],
            "usage": { "prompt_tokens": 90, "completion_tokens": 12 }
        }),
    ]))
    .await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert_eq!(
        report.timings.get("agent_outcome_code").copied(),
        Some(1),
        "the prose verdict was parsed as a clear"
    );
    let cred = report
        .findings
        .iter()
        .find(|f| f.rule_id == "YARA-CRED-001")
        .expect("kept");
    assert_eq!(
        cred.confidence,
        Confidence::Low,
        "the heuristic was cleared"
    );
    assert_eq!(report.verdict, RiskVerdict::Clean);
}

#[tokio::test]
async fn reasoning_effort_rejection_retries_with_none() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CRED_PACKAGE_FILES);
    let script = Mutex::new(vec![
        (200, finish_response("benign", &[])),
        (
            200,
            tool_call_response(
                "c1",
                "read_file",
                &json!({"path": "b.js", "start_line": 1, "end_line": 6}),
            ),
        ),
        (
            400,
            json!({
                "error": {
                    "message": "Function tools with reasoning_effort are not supported for this model. To use function tools, use /v1/responses or set reasoning_effort to 'none'.",
                    "type": "invalid_request_error",
                    "param": "reasoning_effort"
                }
            }),
        ),
    ]);
    let (url, _hits) = serve(move |_request: Value| {
        let mut queue = script.lock().unwrap();
        queue
            .pop()
            .unwrap_or_else(|| (200, finish_response("benign", &[])))
    })
    .await;
    let pipeline = agent_pipeline(cache.path(), &url);
    let report = scan(&pipeline, package.path()).await;

    assert_eq!(
        report.timings.get("agent_outcome_code").copied(),
        Some(1),
        "the loop recovered from the reasoning_effort 400 and cleared"
    );
    let cred = report
        .findings
        .iter()
        .find(|f| f.rule_id == "YARA-CRED-001")
        .expect("kept");
    assert_eq!(cred.confidence, Confidence::Low);
}

#[tokio::test]
async fn replay_cache_serves_the_second_scan_without_new_requests() {
    let cache = tempfile::tempdir().unwrap();
    let package = tempfile::tempdir().unwrap();
    write_package(package.path(), CRED_PACKAGE_FILES);
    let script = vec![
        tool_call_response(
            "c1",
            "read_file",
            &json!({"path": "b.js", "start_line": 1, "end_line": 6}),
        ),
        finish_response(
            "malicious",
            &[agent_finding("credential_exfiltration", "b.js")],
        ),
    ];
    let (url, hits) = serve(scripted_endpoint(script)).await;
    let pipeline = agent_pipeline(cache.path(), &url);

    let first = scan(&pipeline, package.path()).await;
    let hits_after_first = hits.load(Ordering::SeqCst);
    assert_eq!(hits_after_first, 2);
    let usage_first = first.usage.as_ref().unwrap().agent.clone().unwrap();

    let second = scan(&pipeline, package.path()).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_after_first,
        "the replay cache answers the whole second audit"
    );
    assert_eq!(first.verdict, second.verdict);
    assert_eq!(first.risk_score, second.risk_score);
    let usage_second = second.usage.as_ref().unwrap().agent.clone().unwrap();
    assert_eq!(
        usage_second.input_tokens, 0,
        "replayed answers cost nothing"
    );
    assert!(usage_first.input_tokens > 0);
}
