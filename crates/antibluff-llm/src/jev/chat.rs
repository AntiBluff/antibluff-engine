//! The Jev questioner over an OpenAI-compatible chat-completions endpoint.
//!
//! SystemOne is the calibrated native protocol; this module is the translation
//! layer for everything else — OpenAI, OpenRouter, Groq, a local Ollama, any
//! endpoint that speaks chat completions.

use super::decide::Answers;
use super::questions::ResolvedQuestion;
use crate::prompts::{render_chat_question, render_template, DEFAULT_JEV_CHAT_SYSTEM_PROMPT};
use serde_json::{json, Value};

#[cfg(test)]
mod tests;

/// Build the chat-completions request body for one SystemOne-shaped request.
pub(crate) fn build_request(
    model: &str,
    temperature: f64,
    system_prompt: Option<&str>,
    jev_body: &[u8],
    questions: &[ResolvedQuestion],
) -> Result<Vec<u8>, String> {
    let doc: Value = serde_json::from_slice(jev_body)
        .map_err(|e| format!("the serialized Jev request is not JSON: {e}"))?;
    let state = doc
        .get("state")
        .ok_or_else(|| "the serialized Jev request has no `state`".to_string())?;
    let state_text = serde_json::to_string(state)
        .map_err(|e| format!("the Jev request state is not serializable: {e}"))?;

    let definitions: String = questions.iter().map(render_chat_question).collect();
    let system = render_template(
        system_prompt
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(DEFAULT_JEV_CHAT_SYSTEM_PROMPT),
        &[("questions", definitions.as_str())],
    );

    let request = json!({
        "model": model,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": state_text},
        ],
    });
    serde_json::to_vec(&request).map_err(|e| format!("the chat request is not serializable: {e}"))
}

/// One chat request without its sampling temperature, for the endpoint that
/// rejected the field — reasoning models only support their own default.
pub(crate) fn without_temperature(body: &[u8]) -> Option<Vec<u8>> {
    let mut doc: Value = serde_json::from_slice(body).ok()?;
    doc.as_object_mut()?.remove("temperature");
    serde_json::to_vec(&doc).ok()
}

/// Read the answer map out of one chat-completions response.
pub(crate) fn parse_response(
    doc: &Value,
    questions: &[ResolvedQuestion],
) -> Result<Answers, String> {
    let content = doc
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .and_then(|message| message.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| "chat response has no choices[0].message.content".to_string())?;
    let answers_doc = extract_json(content)?;
    // A model that followed the contract nests the map under "answers"; one
    // that answered with the bare map is accepted too.
    let answers = answers_doc.get("answers").unwrap_or(&answers_doc);
    Answers::from_chat_json(answers, questions)
}

/// The live spend one chat-completions response reports: OpenAI's
/// `prompt_tokens`/`completion_tokens` shape or Sarvam's
/// `input_tokens`/`output_tokens` shape, whichever is present.
pub(crate) fn usage(doc: &Value) -> (u64, u64) {
    let usage = doc.get("usage");
    let input = usage
        .and_then(|u| u.get("prompt_tokens").or_else(|| u.get("input_tokens")))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = usage
        .and_then(|u| {
            u.get("completion_tokens")
                .or_else(|| u.get("output_tokens"))
        })
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (input, output)
}

/// Parse a message's content as JSON, tolerating a markdown fence and stray
/// prose around the object.
fn extract_json(content: &str) -> Result<Value, String> {
    let trimmed = strip_code_fence(content.trim());
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Ok(value);
    }
    let start = trimmed.find('{');
    let end = trimmed.rfind('}');
    match (start, end) {
        (Some(start), Some(end)) if start < end => {
            let slice = &trimmed[start..=end];
            serde_json::from_str(slice).map_err(|e| format!("message content is not JSON: {e}"))
        }
        _ => Err("message content is not a JSON object".to_string()),
    }
}

/// Remove one markdown code fence around the text, if there is one.
fn strip_code_fence(text: &str) -> &str {
    let Some(after_open) = text.strip_prefix("```") else {
        return text;
    };
    let Some(newline) = after_open.find('\n') else {
        return text;
    };
    let body = &after_open[newline + 1..];
    let body = body.strip_prefix('\n').unwrap_or(body);
    match body.strip_suffix("```") {
        Some(inner) => inner.trim_end_matches('\n'),
        None => body.trim_end_matches('\n'),
    }
}
