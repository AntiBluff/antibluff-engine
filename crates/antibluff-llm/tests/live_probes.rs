//! Integration tests for replay-cache bypass on live probes and `LlmAuditOutcome::last_error`.

use antibluff_core::{
    ArtifactFile, Ecosystem, ExtractedArtifact, FileKind, SuspiciousSlice, TargetSpec,
};
use antibluff_llm::jev::questions::QUESTIONS;
use antibluff_llm::jev::{AuditUnit, JevAuditor, JevConfig, JevProtocol, PackageState};
use antibluff_llm::prompts::ContextTextOverrides;
use antibluff_llm::{build_project_context, LlmAuditor, LlmConfig};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "antibluff-llm-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn spawn_sequence_server(responses: Vec<(&'static str, String)>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
    let addr = listener.local_addr().expect("mock server addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    std::thread::spawn(move || {
        for (status_line, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), hits)
}

fn ok_jev_body() -> String {
    let answers: serde_json::Map<String, serde_json::Value> = QUESTIONS
        .iter()
        .map(|q| (q.id.to_string(), serde_json::json!({ "noul": 0.01 })))
        .collect();
    serde_json::json!({
        "answers": answers,
        "usage": { "input_tokens": 30, "output_tokens": 9 }
    })
    .to_string()
}

fn ok_llm_body() -> String {
    serde_json::json!({
        "choices": [{
            "message": {
                "content": r#"{"verdicts":[{"slice_id":"probe","is_malicious_or_vulnerable":false,"classification":"benign","confidence":"high","title":"benign","description":"benign","remediation":"none"}]}"#
            }
        }],
        "usage": { "prompt_tokens": 25, "completion_tokens": 12 }
    })
    .to_string()
}

#[tokio::test]
async fn jev_audit_units_live_bypasses_replay_cache_and_surfaces_errors() {
    let temp = TempDir::new("jev-live");
    let (origin, hits) = spawn_sequence_server(vec![
        ("200 OK", ok_jev_body()),
        (
            "401 Unauthorized",
            r#"{"error":{"message":"revoked token"}}"#.to_string(),
        ),
        ("200 OK", ok_jev_body()),
    ]);

    let cfg = JevConfig::from_settings(
        true,
        format!("{origin}/v1/systemone"),
        None,
        "tev1",
        0.0,
        1,
        4,
        4000,
        5,
        10,
        0.0,
        0.0,
        0.0,
        true,
    )
    .with_protocol(JevProtocol::SystemOne);
    let jev = JevAuditor::with_cache_dir(cfg, &temp.0);
    let probe_file = temp.0.join("index.js");
    std::fs::write(&probe_file, "module.exports = (a, b) => a + b;\n").expect("write probe file");
    let artifact = ExtractedArtifact {
        target: TargetSpec::parse("npm:probe-pkg").expect("parse target"),
        resolved_name: "probe-pkg".to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: Vec::new(),
        archive_sha256: String::new(),
        extract_dir: temp.0.clone(),
        files: vec![ArtifactFile {
            relative_path: "index.js".to_string(),
            absolute_path: probe_file,
            size_bytes: 34,
            sha256: String::new(),
            kind: FileKind::JavaScript,
        }],
        dependencies: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let ctx = build_project_context(
        Ecosystem::Npm,
        &artifact,
        None,
        &[],
        &[],
        &ContextTextOverrides::default(),
    );
    let pkg = PackageState::new("probe-pkg", "1.0.0", &ctx);
    let unit = AuditUnit {
        id: "probe".to_string(),
        file_path: "probe.js".to_string(),
        language: "javascript".to_string(),
        start_line: 1,
        end_line: 1,
        trigger_reason: "connection test".to_string(),
        sources: Vec::new(),
        sinks: Vec::new(),
        code: "module.exports = (a, b) => a + b;\n".to_string(),
        code_truncated: false,
        strong_static_linked: false,
        swept: false,
    };

    // 1. Normal audit populates jev-replay.redb.
    let first = jev.audit_units(&pkg, std::slice::from_ref(&unit)).await;
    assert_eq!(first.failed_requests, 0);
    assert_eq!(first.cache_hits, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Second normal audit serves from replay cache without hitting the server.
    let cached = jev.audit_units(&pkg, std::slice::from_ref(&unit)).await;
    assert_eq!(cached.failed_requests, 0);
    assert_eq!(cached.cache_hits, 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Live probe bypasses replay cache and observes the 401 failure.
    let failed = jev
        .audit_units_live(&pkg, std::slice::from_ref(&unit))
        .await;
    assert_eq!(failed.failed_requests, 1);
    assert_eq!(failed.cache_hits, 0);
    assert!(
        failed
            .first_error
            .as_deref()
            .is_some_and(|e| e.contains("HTTP 401") && e.contains("revoked token")),
        "unexpected error: {:?}",
        failed.first_error
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 4. Subsequent live probe is not blocked by prior 401 and observes recovery.
    let recovered = jev
        .audit_units_live(&pkg, std::slice::from_ref(&unit))
        .await;
    assert_eq!(recovered.failed_requests, 0);
    assert_eq!(recovered.first_error, None);
    assert_eq!(recovered.cache_hits, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn llm_audit_slices_detailed_live_bypasses_replay_cache_and_populates_last_error() {
    let temp = TempDir::new("llm-live");
    let invalid_json_body = serde_json::json!({
        "choices": [{ "message": { "content": "not valid audit json" } }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
    })
    .to_string();
    let (origin, hits) = spawn_sequence_server(vec![
        ("200 OK", ok_llm_body()),
        (
            "401 Unauthorized",
            r#"{"error":{"message":"invalid api key"}}"#.to_string(),
        ),
        ("200 OK", invalid_json_body),
    ]);

    let cfg = LlmConfig::from_settings(
        false,
        &format!("{origin}/v1"),
        None,
        "local-test-model",
        0.0,
        4,
        5,
        None,
        None,
    );
    let llm = LlmAuditor::with_cache_dir(cfg, &temp.0);
    let slice = SuspiciousSlice {
        id: "probe".to_string(),
        file_path: "probe.js".to_string(),
        language: "javascript".to_string(),
        trigger_reason: "connection test".to_string(),
        sources: Vec::new(),
        sinks: Vec::new(),
        start_line: 1,
        end_line: 1,
        code: "module.exports = (a, b) => a + b;\n".to_string(),
    };

    // 1. Normal audit populates llm-replay.redb.
    let first = llm
        .audit_slices_detailed(
            Ecosystem::Npm,
            "probe-pkg",
            "1.0.0",
            None,
            None,
            &[],
            std::slice::from_ref(&slice),
        )
        .await;
    assert!(first.completed);
    assert_eq!(first.last_error, None);
    assert_eq!(first.usage.requests, 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Second normal audit hits llm-replay.redb without network traffic.
    let cached = llm
        .audit_slices_detailed(
            Ecosystem::Npm,
            "probe-pkg",
            "1.0.0",
            None,
            None,
            &[],
            std::slice::from_ref(&slice),
        )
        .await;
    assert!(cached.completed);
    assert_eq!(cached.last_error, None);
    assert_eq!(cached.usage.requests, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Live probe bypasses replay cache and surfaces HTTP 401 in last_error.
    let auth_fail = llm
        .audit_slices_detailed_live(
            Ecosystem::Npm,
            "probe-pkg",
            "1.0.0",
            None,
            None,
            &[],
            std::slice::from_ref(&slice),
        )
        .await;
    assert!(!auth_fail.completed);
    assert!(
        auth_fail
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("HTTP 401") && e.contains("invalid api key")),
        "unexpected last_error: {:?}",
        auth_fail.last_error
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 4. Live probe surfaces JSON parse errors in last_error.
    let parse_fail = llm
        .audit_slices_detailed_live(
            Ecosystem::Npm,
            "probe-pkg",
            "1.0.0",
            None,
            None,
            &[],
            std::slice::from_ref(&slice),
        )
        .await;
    assert!(!parse_fail.completed);
    assert!(
        parse_fail
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("Failed to parse LLM JSON response")),
        "unexpected last_error: {:?}",
        parse_fail.last_error
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // 5. Stopped server surfaces a clear transport error without hitting replay cache.
    let conn_fail = llm
        .audit_slices_detailed_live(
            Ecosystem::Npm,
            "probe-pkg",
            "1.0.0",
            None,
            None,
            &[],
            std::slice::from_ref(&slice),
        )
        .await;
    assert!(!conn_fail.completed);
    assert!(
        conn_fail
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("Connection failed") || e.contains("error sending request")),
        "unexpected last_error: {:?}",
        conn_fail.last_error
    );
}
