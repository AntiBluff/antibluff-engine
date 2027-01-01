use antibluff_llm::jev::questions::QUESTIONS;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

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

#[test]
fn doctor_probe_reports_readiness_latency_and_errors_while_bypassing_proxies() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let (poison_proxy, proxy_hits) = spawn_sequence_server(vec![
        ("403 Forbidden", "proxy blocked".to_string()),
        ("403 Forbidden", "proxy blocked".to_string()),
    ]);
    let (jev_origin, jev_hits) =
        spawn_sequence_server(vec![("200 OK", ok_jev_body()), ("200 OK", ok_jev_body())]);
    let (llm_origin, llm_hits) = spawn_sequence_server(vec![
        ("200 OK", ok_llm_body()),
        (
            "401 Unauthorized",
            r#"{"error":{"message":"invalid probe token"}}"#.to_string(),
        ),
    ]);

    let run_probe = || {
        Command::new(env!("CARGO_BIN_EXE_antibluff"))
            .arg("doctor")
            .arg("--probe")
            .current_dir(temp.path())
            .env_remove("OPENAI_API_KEY")
            .env_remove("SARVAM_API_KEY")
            .env_remove("JEV_API_KEY")
            .env_remove("LLM_API_KEY")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("ANTIBLUFF_CACHE_DIR", temp.path())
            .env("ANTIBLUFF_AUDITOR", "jev")
            .env("JEV_PROTOCOL", "systemone")
            .env("JEV_BASE_URL", format!("{jev_origin}/v1/systemone"))
            .env("JEV_MODEL", "tev1")
            .env("LLM_BASE_URL", format!("{llm_origin}/v1"))
            .env("LLM_MODEL", "local-test-model")
            .env("HTTP_PROXY", &poison_proxy)
            .env("HTTPS_PROXY", &poison_proxy)
            .env("ALL_PROXY", &poison_proxy)
            .output()
            .expect("run antibluff doctor --probe")
    };

    // 1. Both auditors ready -> exit 0, reports latency and model, zero poison-proxy hits.
    let ok_out = run_probe();
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    let ok_stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        ok_out.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{ok_stdout}\nstderr:\n{ok_stderr}",
        ok_out.status.code()
    );
    assert!(
        ok_stdout.contains("[OK] Prism Live Probe") && ok_stdout.contains("model=tev1"),
        "missing Prism probe readiness line:\n{ok_stdout}"
    );
    assert!(
        ok_stdout.contains("[OK] LLM Live Probe") && ok_stdout.contains("model=local-test-model"),
        "missing LLM probe readiness line:\n{ok_stdout}"
    );
    assert_eq!(jev_hits.load(Ordering::SeqCst), 1);
    assert_eq!(llm_hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);

    // 2. Second probe hits live servers again (replay cache bypassed) and surfaces HTTP 401.
    let fail_out = run_probe();
    let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
    assert_eq!(
        fail_out.status.code(),
        Some(1),
        "expected exit 1 on failed probe:\n{fail_stdout}"
    );
    assert!(
        fail_stdout.contains("[OK] Prism Live Probe"),
        "expected Prism probe to stay OK:\n{fail_stdout}"
    );
    assert!(
        fail_stdout.contains("[FAIL] LLM Live Probe")
            && fail_stdout.contains("HTTP 401")
            && fail_stdout.contains("invalid probe token"),
        "expected LLM probe failure with HTTP 401 detail:\n{fail_stdout}"
    );
    assert_eq!(jev_hits.load(Ordering::SeqCst), 2);
    assert_eq!(llm_hits.load(Ordering::SeqCst), 2);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}
