//! Local HTTP stand-ins for the Jev and generative-auditor APIs.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A one-request-per-connection HTTP server. `respond` maps a request body to a status and a
/// JSON response.
pub async fn serve(
    respond: impl Fn(Value) -> (u16, Value) + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let respond = Arc::new(respond);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let respond = respond.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let body = loop {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    let Some(head_end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buffer[..head_end]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if buffer.len() >= head_end + 4 + length {
                        break buffer[head_end + 4..head_end + 4 + length].to_vec();
                    }
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let request = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, response) = respond(request);
                let payload = response.to_string();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, hits)
}

/// Jev stand-in: `MOCK_EXFIL` in the code is a confident "sends secrets out", `MOCK_UNSURE`
/// is an undecided broad answer, anything else is a confident "nothing here".
pub fn jev_answers(request: Value) -> (u16, Value) {
    let code = request["state"]["code"].as_str().unwrap_or_default();
    let mut answers = serde_json::Map::new();
    for id in request["questions"].as_object().unwrap().keys() {
        let p = match id.as_str() {
            "malicious_overall" if code.contains("MOCK_EXFIL") => 0.97,
            "sends_secrets_out" if code.contains("MOCK_EXFIL") => 0.96,
            "malicious_overall" if code.contains("MOCK_UNSURE") => 0.4,
            _ => 0.01,
        };
        answers.insert(id.clone(), json!({ "noul": p }));
    }
    (
        200,
        json!({ "answers": answers, "usage": { "input_tokens": 100 }, "model": "jev-test" }),
    )
}

/// Chat-protocol Jev stand-in: answers the question titles the system message
/// defines, judging the state JSON the user message carries.
pub fn jev_chat_answers(request: Value) -> (u16, Value) {
    let messages = request["messages"].as_array().cloned().unwrap_or_default();
    let system = messages
        .first()
        .and_then(|m| m["content"].as_str())
        .unwrap_or_default();
    let state: Value = messages
        .get(1)
        .and_then(|m| m["content"].as_str())
        .and_then(|text| serde_json::from_str(text).ok())
        .unwrap_or(Value::Null);
    let code = state["code"].as_str().unwrap_or_default();
    let mut answers = serde_json::Map::new();
    for line in system.lines() {
        let Some(title) = line.strip_prefix("Question: ") else {
            continue;
        };
        let p = match title {
            "malicious_overall" if code.contains("MOCK_EXFIL") => 0.97,
            "sends_secrets_out" if code.contains("MOCK_EXFIL") => 0.96,
            "malicious_overall" if code.contains("MOCK_UNSURE") => 0.4,
            _ => 0.01,
        };
        answers.insert(title.to_string(), json!(p));
    }
    let content = json!({ "answers": answers }).to_string();
    (
        200,
        json!({
            "choices": [{"message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            "model": "jev-test",
        }),
    )
}

/// Generative-auditor stand-in: slice 0 is benign with high confidence, slice 1 is
/// reported as a backdoor. An add-only audit must keep the second and ignore the first.
pub fn generative_answers(_request: Value) -> (u16, Value) {
    let content = json!({ "verdicts": [
        { "slice_index": 0, "is_malicious_or_vulnerable": false, "classification": "benign",
          "severity": "LOW", "confidence": "HIGH", "title": "ok", "explanation": "ok" },
        { "slice_index": 1, "is_malicious_or_vulnerable": true, "classification": "backdoor_obfuscation",
          "severity": "HIGH", "confidence": "HIGH", "title": "Hidden loader",
          "explanation": "Decodes and runs a payload.", "cwe_id": "CWE-506" },
    ]})
    .to_string();
    (
        200,
        json!({ "choices": [{ "message": { "role": "assistant", "content": content } }] }),
    )
}

/// Jev stand-in that rejects every distinct request body once with a hard non-retryable
/// error (400), then answers it normally on the stage-level retry pass.
pub async fn serve_flaky_once() -> (String, Arc<AtomicUsize>) {
    let seen: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
    serve(move |request| {
        let key = request.to_string();
        let fresh = seen.lock().unwrap().insert(key);
        if fresh {
            (400, json!({"error": "bad request"}))
        } else {
            jev_answers(request)
        }
    })
    .await
}
