//! Shared environment, URL normalization, and response parsing helpers for OpenAI-compatible auditors.

use antibluff_core::TokenSpend;
use serde_json::Value;
use std::time::Duration;

pub(crate) fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub(crate) fn is_sarvam_url(url: &str) -> bool {
    url.contains("sarvam.ai")
}

/// True iff the parsed URL's host is strictly a loopback host (`localhost`,
/// `127.0.0.0/8`, or `::1`), avoiding substring false matches like `evil-localhost.com`.
pub(crate) fn is_loopback(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    match parsed.host_str() {
        Some(h) if h.eq_ignore_ascii_case("localhost") || h == "[::1]" || h == "::1" => true,
        Some(h) => h
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

/// Build a Stage-4 `reqwest::Client` that bypasses system/environment proxies
/// (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, macOS system proxy) whenever the
/// configured endpoint targets a loopback host.
pub(crate) fn build_http_client(base_url: &str, timeout_secs: u64) -> reqwest::Client {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs.max(1)));
    if is_loopback(base_url) {
        builder = builder.no_proxy();
    }
    match builder.build() {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!("HTTP client builder failed (using default): {err}");
            reqwest::Client::default()
        }
    }
}

/// Append `/chat/completions` when the base URL ends in a version segment —
/// `/v1`…`/v4` (OpenAI, OpenRouter, Groq, Sarvam, Mistral, DeepSeek), or
/// Gemini's compatibility layer (`/v1beta/openai`, `/openai`). A URL that
/// already ends in `/chat/completions` is kept as-is; anything else is taken
/// as already pointing at the full request path.
pub(crate) fn normalize_chat_completions_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        return trimmed.to_string();
    }
    const VERSION_SUFFIXES: [&str; 6] = ["/v1", "/v2", "/v3", "/v4", "/v1beta/openai", "/openai"];
    if VERSION_SUFFIXES
        .iter()
        .any(|suffix| trimmed.ends_with(suffix))
    {
        return format!("{trimmed}/chat/completions");
    }
    trimmed.to_string()
}

/// Token usage of one OpenAI-compatible response. Both `prompt_tokens`/`completion_tokens`
/// and `input_tokens`/`output_tokens` spellings are accepted.
pub(crate) fn parse_openai_usage(doc: &Value) -> TokenSpend {
    let usage = doc.get("usage");
    let input_tokens = usage
        .and_then(|u| u.get("prompt_tokens").or_else(|| u.get("input_tokens")))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = usage
        .and_then(|u| {
            u.get("completion_tokens")
                .or_else(|| u.get("output_tokens"))
        })
        .and_then(Value::as_u64)
        .unwrap_or(0);
    TokenSpend {
        requests: 1,
        input_tokens,
        output_tokens,
    }
}

pub(crate) fn extract_json_object(s: &str) -> Option<&str> {
    let start = s.find('{')?;
    let end = s.rfind('}')?;
    (end >= start).then_some(&s[start..=end])
}
