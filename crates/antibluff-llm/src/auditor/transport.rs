//! Prompt assembly, OpenAI-compatible HTTP transport, replay caching, and usage parsing.

use super::url::{extract_json_object, is_sarvam_url, parse_openai_usage};
use super::verdicts::{verdicts_to_outcome, LlmBatchResponse, LlmSliceVerdict};
use super::{LlmAuditOutcome, LlmAuditor};
use crate::prompts::{
    non_blank, render_template, DEFAULT_LLM_SLICE_TEMPLATE, DEFAULT_LLM_SYSTEM_PROMPT,
    DEFAULT_LLM_USER_HEADER_TEMPLATE,
};
use antibluff_core::{Ecosystem, SuspiciousSlice, TokenSpend};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;

impl LlmAuditor {
    pub(super) async fn audit_batch_with_cache(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        project_context: &str,
        slices: &[&SuspiciousSlice],
        use_replay_cache: bool,
    ) -> Result<LlmAuditOutcome> {
        let prompts = &self.config.prompts;
        let system_prompt =
            non_blank(prompts.system_prompt.as_ref()).unwrap_or(DEFAULT_LLM_SYSTEM_PROMPT);
        let header_template = non_blank(prompts.user_header_template.as_ref())
            .unwrap_or(DEFAULT_LLM_USER_HEADER_TEMPLATE);
        let slice_template =
            non_blank(prompts.slice_template.as_ref()).unwrap_or(DEFAULT_LLM_SLICE_TEMPLATE);

        let ecosystem_name = ecosystem.to_string();
        let slice_count = slices.len().to_string();
        let mut user_prompt = render_template(
            header_template,
            &[
                ("name", pkg_name),
                ("version", pkg_version),
                ("ecosystem", ecosystem_name.as_str()),
                ("slice_count", slice_count.as_str()),
            ],
        );
        if !project_context.is_empty() {
            user_prompt.push_str(project_context);
            user_prompt.push('\n');
        }
        user_prompt.push('\n');

        for (idx, slice) in slices.iter().enumerate() {
            let code_capped: String = slice.code.chars().take(6000).collect();
            let index = idx.to_string();
            let sources = format!("{:?}", slice.sources);
            let sinks = format!("{:?}", slice.sinks);
            let start_line = slice.start_line.to_string();
            let end_line = slice.end_line.to_string();
            user_prompt.push_str(&render_template(
                slice_template,
                &[
                    ("index", index.as_str()),
                    ("file", slice.file_path.as_str()),
                    ("language", slice.language.as_str()),
                    ("trigger", slice.trigger_reason.as_str()),
                    ("sources", sources.as_str()),
                    ("sinks", sinks.as_str()),
                    ("start_line", start_line.as_str()),
                    ("end_line", end_line.as_str()),
                    ("code", code_capped.as_str()),
                ],
            ));
        }

        let (raw_response, usage) = self
            .call_openai_compatible(system_prompt, &user_prompt, use_replay_cache)
            .await?;

        let json_str = extract_json_object(&raw_response).unwrap_or(&raw_response);
        let verdicts: Vec<LlmSliceVerdict> =
            if let Ok(batch) = serde_json::from_str::<LlmBatchResponse>(json_str) {
                batch.verdicts
            } else if let Ok(single) = serde_json::from_str::<LlmSliceVerdict>(json_str) {
                vec![single]
            } else {
                anyhow::bail!("Failed to parse LLM JSON response: {}", raw_response);
            };

        let mut outcome = verdicts_to_outcome(verdicts, slices);
        outcome.usage = usage;
        Ok(outcome)
    }

    async fn call_openai_compatible(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        use_replay_cache: bool,
    ) -> Result<(String, TokenSpend)> {
        let mut include_temperature = true;
        let mut reasoning_effort = self.config.reasoning_effort.clone();
        let mut retried_reasoning_param = false;
        let mut retried_null_content = false;
        let mut last_err = String::new();
        let mut spent = TokenSpend::default();
        for attempt in 0..4 {
            if attempt > 0 && include_temperature {
                tokio::time::sleep(Duration::from_millis(1200 * attempt as u64)).await;
            }

            let mut body = serde_json::Map::new();
            body.insert("model".to_string(), json!(self.config.model));
            if include_temperature {
                body.insert("temperature".to_string(), json!(self.config.temperature));
            }
            if let Some(effort) = &reasoning_effort {
                body.insert("reasoning_effort".to_string(), json!(effort));
            }
            if let Some(max_tokens) = self.config.max_tokens {
                body.insert("max_tokens".to_string(), json!(max_tokens));
            }
            body.insert(
                "messages".to_string(),
                json!([
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]),
            );
            let body = Value::Object(body);

            let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
            let replay_key = hex::encode(Sha256::digest(&body_bytes));
            if use_replay_cache {
                if let Some(cached) = self
                    .replay
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_json::<String>(&replay_key)
                {
                    return Ok((cached, TokenSpend::default()));
                }
            }

            let mut req = self.client.post(&self.config.base_url).json(&body);
            if let Some(ref key) = self.config.api_key {
                req = req.bearer_auth(key);
            }

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    if err.is_timeout() {
                        anyhow::bail!("Request timed out: {err}");
                    } else if err.is_connect() {
                        anyhow::bail!("Connection failed (endpoint unreachable): {err}");
                    }
                    return Err(err.into());
                }
            };
            let status = resp.status();
            let resp_text = resp.text().await.unwrap_or_default();

            if status.is_success() {
                let doc: Value = serde_json::from_str(&resp_text)
                    .context("Failed to parse OpenAI-compatible JSON envelope")?;
                spent += parse_openai_usage(&doc);
                let message = doc
                    .get("choices")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|choice| choice.get("message"));
                let text = message
                    .and_then(|msg| msg.get("content"))
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty());
                if let Some(text) = text {
                    let text = text.to_string();
                    if use_replay_cache {
                        self.replay
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert_json(&replay_key, &text);
                    }
                    return Ok((text, spent));
                }
                let finish = doc
                    .get("choices")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|choice| choice.get("finish_reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                if is_sarvam_url(&self.config.base_url)
                    && !retried_null_content
                    && reasoning_effort.as_deref() != Some("none")
                {
                    retried_null_content = true;
                    reasoning_effort = Some("none".to_string());
                    last_err = format!(
                        "Sarvam response had empty content (finish_reason={finish}); retrying with reasoning_effort=none"
                    );
                    continue;
                }
                anyhow::bail!(
                    "OpenAI-compatible response missing choices[0].message.content (finish_reason={finish}) from {}",
                    self.config.base_url
                );
            }

            if status.as_u16() == 400 && resp_text.contains("temperature") && include_temperature {
                include_temperature = false;
                continue;
            }
            if status.as_u16() == 400
                && resp_text.contains("reasoning_effort")
                && !retried_reasoning_param
            {
                retried_reasoning_param = true;
                if reasoning_effort.is_none() {
                    reasoning_effort = Some("none".to_string());
                } else {
                    reasoning_effort = None;
                }
                continue;
            }

            let snippet: String = resp_text.chars().take(300).collect();
            last_err = format!("HTTP {} from {}: {}", status, self.config.base_url, snippet);
            if !use_replay_cache || (status.as_u16() != 429 && !status.is_server_error()) {
                break;
            }
        }

        anyhow::bail!("{}", last_err)
    }
}
