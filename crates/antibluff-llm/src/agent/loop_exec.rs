//! Multi-round tool-calling loop for [`AgentAuditor`].

use super::compaction::{compact_messages, wrap_untrusted_tool_output};
use super::outcome::{
    extract_tool_calls, finalize_outcome_async, gate_check_finish_async, LoopState, ParsedCall,
};
use super::runner::AgentAuditor;
use super::types::{
    parse_finish_args, parse_finish_from_text, AgentAuditOutcome, AgentFinish, AgentToolset,
};
use crate::auditor::parse_openai_usage;
use futures::future::join_all;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct ExecutedToolCall {
    id: String,
    name: String,
    path: Option<String>,
    ok: bool,
    raw_len: usize,
    content: String,
}

impl AgentAuditor {
    /// The conversation: system prompt, referral context, then tool-call rounds until
    /// `finish`, a budget, or the wall clock stops it.
    pub(super) async fn run_tool_loop(
        &self,
        toolset: Arc<dyn AgentToolset>,
        system_prompt: String,
        tool_definitions: Value,
        user_message: String,
        fence_nonce: &str,
    ) -> AgentAuditOutcome {
        let deadline = Instant::now() + Duration::from_secs(self.config.total_timeout_secs);
        let mut messages: Vec<Value> = vec![
            json!({"role": "system", "content": system_prompt}),
            json!({"role": "user", "content": user_message}),
        ];
        let mut state = LoopState::default();
        let mut finish: Option<AgentFinish> = None;
        let mut nudged_without_tool_call = false;
        let mut gate_retried = false;

        while state.rounds < self.config.max_rounds && Instant::now() < deadline {
            state.rounds += 1;
            compact_messages(&mut messages, self.config.context_char_budget);
            let force_finish = state.tool_calls_used >= self.config.max_tool_calls
                || state.rounds == self.config.max_rounds;
            let body = self.build_request_body(&messages, &tool_definitions, force_finish);
            let doc = match self.send_round(body).await {
                Ok(doc) => doc,
                Err(error) => {
                    tracing::warn!("agentic audit round failed: {error}");
                    state.termination_reason = "api_error".to_string();
                    break;
                }
            };
            state.spent += parse_openai_usage(&doc);
            let Some(message) = doc
                .get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("message"))
                .cloned()
            else {
                tracing::warn!("agentic audit response has no choices[0].message");
                state.termination_reason = "empty_response".to_string();
                break;
            };
            let calls = extract_tool_calls(&message);
            if calls.is_empty() {
                let content = message.get("content").and_then(Value::as_str).unwrap_or("");
                if let Some(parsed) = parse_finish_from_text(content) {
                    finish = Some(parsed);
                    state.termination_reason = "finish_from_text".to_string();
                    break;
                }
                if nudged_without_tool_call {
                    tracing::warn!("agentic audit answered without a tool call twice; stopping");
                    state.termination_reason = "no_tool_call".to_string();
                    break;
                }
                nudged_without_tool_call = true;
                messages.push(message);
                messages.push(json!({
                    "role": "user",
                    "content": "You answered without calling a tool. Call the `finish` tool now with your structured verdict."
                }));
                continue;
            }
            messages.push(message);

            let finish_call = self
                .execute_turn_calls(calls, &toolset, fence_nonce, &mut state, &mut messages)
                .await;

            if let Some((finish_id, trailing_ids, candidate)) = finish_call {
                let can_retry = !gate_retried
                    && state.rounds < self.config.max_rounds
                    && state.tool_calls_used < self.config.max_tool_calls;
                let rejection = gate_check_finish_async(
                    Arc::clone(&toolset),
                    candidate.clone(),
                    state.investigated.clone(),
                    state.tool_calls_used,
                )
                .await;
                if let Some(rejection) = rejection {
                    if can_retry {
                        gate_retried = true;
                        state.trace_calls.push(json!({
                            "round": state.rounds,
                            "tool": "finish",
                            "ok": false,
                            "gate_rejection": rejection,
                        }));
                        messages.push(json!({
                            "role": "tool",
                            "tool_call_id": finish_id,
                            "content": rejection,
                        }));
                        for trailing_id in trailing_ids {
                            messages.push(json!({
                                "role": "tool",
                                "tool_call_id": trailing_id,
                                "content": "Skipped because `finish` was called earlier in the same turn."
                            }));
                        }
                        continue;
                    }
                }
                finish = Some(candidate);
                state.termination_reason = "finish".to_string();
                break;
            }
        }

        if finish.is_none()
            && state.termination_reason == "max_rounds"
            && Instant::now() >= deadline
        {
            state.termination_reason = "timeout".to_string();
        }

        finalize_outcome_async(toolset, finish, state).await
    }

    async fn execute_turn_calls(
        &self,
        calls: Vec<ParsedCall>,
        toolset: &Arc<dyn AgentToolset>,
        fence_nonce: &str,
        state: &mut LoopState,
        messages: &mut Vec<Value>,
    ) -> Option<(String, Vec<String>, AgentFinish)> {
        let mut finish_call: Option<(String, AgentFinish)> = None;
        let mut trailing_after_finish: Vec<String> = Vec::new();
        let mut batch_futs = Vec::new();
        let mut immediate_replies: Vec<(String, String)> = Vec::new();

        for call in calls {
            if finish_call.is_some() {
                trailing_after_finish.push(call.id);
                continue;
            }
            if call.name == "finish" {
                finish_call = Some((call.id, parse_finish_args(&call.raw_args)));
                continue;
            }
            if state.tool_calls_used >= self.config.max_tool_calls {
                immediate_replies.push((
                    call.id,
                    "Tool budget exhausted: no more tool calls are available. Call `finish` now with your structured verdict."
                        .to_string(),
                ));
                continue;
            }
            let args = match serde_json::from_str::<Value>(&call.raw_args) {
                Ok(v) => v,
                Err(err) => {
                    immediate_replies.push((
                        call.id,
                        format!(
                            "Tool error: invalid JSON arguments for `{}`: {err}",
                            call.name
                        ),
                    ));
                    continue;
                }
            };
            state.tool_calls_used += 1;
            let path = args.get("path").and_then(Value::as_str).map(str::to_string);
            let toolset_clone = Arc::clone(toolset);
            let call_name = call.name.clone();
            batch_futs.push(async move {
                let executed =
                    tokio::task::spawn_blocking(move || toolset_clone.execute(&call_name, &args))
                        .await
                        .unwrap_or_else(|panic| Err(format!("tool panicked: {panic}")));
                let (ok, content) = match executed {
                    Ok(value) => (true, value.to_string()),
                    Err(text) => (false, format!("Tool error: {text}")),
                };
                let raw_len = content.len();
                ExecutedToolCall {
                    id: call.id,
                    name: call.name,
                    path,
                    ok,
                    raw_len,
                    content,
                }
            });
        }

        for item in join_all(batch_futs).await {
            if let Some(path) = item.path {
                state.investigated.insert(path);
            }
            state.trace_calls.push(json!({
                "round": state.rounds,
                "tool": item.name,
                "ok": item.ok,
                "chars": item.raw_len,
            }));
            let wrapped = if item.ok {
                wrap_untrusted_tool_output(&item.content, fence_nonce)
            } else {
                item.content
            };
            messages.push(json!({
                "role": "tool",
                "tool_call_id": item.id,
                "content": wrapped,
            }));
        }

        for (id, content) in immediate_replies {
            messages.push(json!({
                "role": "tool",
                "tool_call_id": id,
                "content": content,
            }));
        }

        finish_call.map(|(id, cand)| (id, trailing_after_finish, cand))
    }
}
