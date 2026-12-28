//! HTTP request/retry execution for [`JevClient`].

use super::super::chat;
use super::super::decide::Answers;
use super::super::questions::ResolvedQuestion;
use super::config::{is_loopback, JevProtocol};
use super::state::{dump_request, Answered, CachedAnswer, JevClient};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

const MAX_ATTEMPTS: u32 = 6;
const RETRYABLE: [u16; 6] = [429, 529, 500, 502, 503, 504];

impl JevClient {
    /// Send one serialized request, optionally bypassing the replay cache for live probes.
    pub async fn ask_with_cache(
        &self,
        body: Vec<u8>,
        questions: &[ResolvedQuestion],
        use_replay_cache: bool,
    ) -> Result<Answered, String> {
        let mut include_temperature = true;
        let mut outgoing: Vec<u8> = match self.config.protocol {
            JevProtocol::SystemOne => body,
            JevProtocol::OpenAiChat => chat::build_request(
                &self.config.model,
                self.config.temperature,
                self.config.chat_system_prompt.as_deref(),
                &body,
                questions,
            )?,
        };
        let url = match self.config.protocol {
            JevProtocol::SystemOne => self.config.base_url.clone(),
            JevProtocol::OpenAiChat => self.config.chat_url(),
        };
        let auth = match self.config.api_key.as_deref() {
            Some(key) => Some(key.to_string()),
            None if is_loopback(&url) => None,
            None => return Err("no API key is set for the Jev questioner".to_string()),
        };
        let mut replay_key = hex::encode(Sha256::digest(&outgoing));
        if use_replay_cache {
            if let Some(cached) = self
                .replay
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_json::<CachedAnswer>(&replay_key)
            {
                return Ok(Answered {
                    answers: Answers(cached.answers),
                    input_tokens: cached.input_tokens,
                    output_tokens: cached.output_tokens,
                    from_cache: true,
                });
            }
            dump_request(&replay_key, &outgoing);
        }
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| "request limiter closed".to_string())?;

        let mut delay = Duration::from_secs(1);
        let mut last_error = String::new();
        for _ in 0..MAX_ATTEMPTS {
            if use_replay_cache {
                self.wait_if_paused().await;
                if let Some(reason) = self.blocked_reason() {
                    return Err(reason);
                }
            }
            let mut request = self
                .http
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(outgoing.clone());
            if let Some(api_key) = auth.as_deref() {
                request = request.bearer_auth(api_key);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(e) => {
                    last_error = format!("transport: {e}");
                    if !use_replay_cache {
                        return Err(last_error);
                    }
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|secs| secs.is_finite() && *secs >= 0.0);
            let text = match response.text().await {
                Ok(text) => text,
                Err(e) => {
                    last_error = format!("transport: {e}");
                    if !use_replay_cache {
                        return Err(last_error);
                    }
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                    continue;
                }
            };

            if status == 200 {
                let doc: Value = serde_json::from_str(&text)
                    .map_err(|e| format!("response is not JSON: {e}"))?;
                let (answers, input_tokens, output_tokens) = match self.config.protocol {
                    JevProtocol::SystemOne => {
                        let answers = Answers::from_response(&doc, questions)?;
                        let usage = doc.get("usage");
                        let input_tokens = usage
                            .and_then(|u| u.get("input_tokens"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let output_tokens = usage
                            .and_then(|u| u.get("output_tokens"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        (answers, input_tokens, output_tokens)
                    }
                    JevProtocol::OpenAiChat => {
                        let answers = chat::parse_response(&doc, questions)?;
                        let (input_tokens, output_tokens) = chat::usage(&doc);
                        (answers, input_tokens, output_tokens)
                    }
                };
                self.clear_block();
                if use_replay_cache {
                    self.replay
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert_json(
                            &replay_key,
                            &CachedAnswer {
                                answers: answers.0.clone(),
                                input_tokens,
                                output_tokens,
                            },
                        );
                }
                return Ok(Answered {
                    answers,
                    input_tokens,
                    output_tokens,
                    from_cache: false,
                });
            }

            let snippet: String = text.chars().take(300).collect();
            last_error = format!("HTTP {status}: {snippet}");
            if matches!(status, 401..=403) {
                if use_replay_cache {
                    self.block(&last_error);
                }
                return Err(last_error);
            }
            if status == 400
                && self.config.protocol == JevProtocol::OpenAiChat
                && include_temperature
                && text.contains("temperature")
            {
                include_temperature = false;
                if let Some(bytes) = chat::without_temperature(&outgoing) {
                    outgoing = bytes;
                    replay_key = hex::encode(Sha256::digest(&outgoing));
                    if use_replay_cache {
                        dump_request(&replay_key, &outgoing);
                    }
                    continue;
                }
            }
            if !use_replay_cache || !RETRYABLE.contains(&status) {
                return Err(last_error);
            }
            let wait = retry_after.map(Duration::from_secs_f64).unwrap_or(delay);
            if status == 429 || status == 529 {
                self.pause_all(wait);
            } else {
                tokio::time::sleep(wait).await;
            }
            delay = (delay * 2).min(Duration::from_secs(30));
        }
        Err(last_error)
    }
}
