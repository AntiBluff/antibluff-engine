//! OpenAI-compatible HTTP round transport for the agentic auditor.

use super::runner::AgentAuditor;
use serde_json::{json, Value};
use std::time::Duration;

/// Statuses worth one retry. The agent loop is bounded by its own wall-clock deadline,
/// so the per-request retry budget is small.
const RETRYABLE: [u16; 5] = [429, 500, 502, 503, 504];
/// How many times one chat-completions round is attempted before the loop gives up
/// on that round (and, since a broken round breaks the trajectory, on the package).
const MAX_ATTEMPTS: u32 = 3;

impl AgentAuditor {
    pub(super) fn build_request_body(
        &self,
        messages: &[Value],
        tools: &Value,
        force_finish: bool,
    ) -> Value {
        let mut body = self.build_plain_request_body(messages);
        body["tools"] = tools.clone();
        body["tool_choice"] = if force_finish {
            json!({"type": "function", "function": {"name": "finish"}})
        } else {
            json!("auto")
        };
        body
    }

    pub(super) fn build_plain_request_body(&self, messages: &[Value]) -> Value {
        let mut body = json!({
            "model": self.config.model,
            "temperature": self.config.temperature,
            "messages": messages,
        });
        if let Some(max_tokens) = self.config.max_tokens {
            body["max_tokens"] = json!(max_tokens);
        }
        if let Some(effort) = &self.config.reasoning_effort {
            body["reasoning_effort"] = json!(effort);
        }
        body
    }

    /// One chat-completions round with the codebase's retry conventions: retryable
    /// statuses back off; a 400 that complains about `temperature`, `reasoning_effort`,
    /// or `tool_choice` adjusts the body and retries.
    pub(super) async fn send_round(&self, mut body: Value) -> Result<Value, String> {
        let mut last_error = String::from("no request was sent");
        for attempt in 0..MAX_ATTEMPTS {
            let bytes = serde_json::to_vec(&body)
                .map_err(|e| format!("failed to serialize request body: {e}"))?;
            let mut request = self.http.post(&self.config.base_url);
            if let Some(ref key) = self.config.api_key {
                request = request.bearer_auth(key);
            }
            let response = match request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes)
                .send()
                .await
            {
                Ok(r) => r,
                Err(error) => {
                    last_error = error.to_string();
                    retry_backoff(attempt).await;
                    continue;
                }
            };
            let status = response.status().as_u16();
            let text = match response.text().await {
                Ok(text) => text,
                Err(error) => {
                    last_error = format!("failed to read HTTP {status} body: {error}");
                    retry_backoff(attempt).await;
                    continue;
                }
            };
            if status == 200 {
                return serde_json::from_str::<Value>(&text)
                    .map_err(|e| format!("invalid JSON response: {e}"));
            }
            if status == 400 {
                if let Some(reason) = adjust_bad_request_body(&mut body, &text) {
                    last_error = reason.to_string();
                    continue;
                }
                return Err(format!("endpoint rejected the request: {text}"));
            }
            if RETRYABLE.contains(&status) {
                last_error = format!("HTTP {status}");
                retry_backoff(attempt).await;
                continue;
            }
            return Err(format!("HTTP {status}: {text}"));
        }
        Err(last_error)
    }
}

async fn retry_backoff(attempt: u32) {
    if attempt + 1 < MAX_ATTEMPTS {
        tokio::time::sleep(Duration::from_secs(u64::from(attempt) + 1)).await;
    }
}

fn adjust_bad_request_body(body: &mut Value, text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("temperature") {
        if let Some(object) = body.as_object_mut() {
            object.remove("temperature");
        }
        return Some("endpoint rejected `temperature`; retrying without it");
    }
    if lower.contains("reasoning_effort") {
        body["reasoning_effort"] = json!("none");
        return Some(
            "endpoint rejected tools with a default reasoning effort; retrying with reasoning_effort=none",
        );
    }
    if lower.contains("tool_choice") {
        body["tool_choice"] = json!("auto");
        return Some("endpoint rejected forced `tool_choice`; retrying with tool_choice=auto");
    }
    None
}
