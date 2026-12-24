//! Configuration for the generative LLM auditor.

use super::url::{is_loopback, is_sarvam_url, non_empty_env, normalize_chat_completions_url};

/// Default generative-auditor endpoint (Sarvam chat completions).
const DEFAULT_BASE_URL: &str = "https://api.sarvam.ai/v2";
/// Default generative-auditor model.
const DEFAULT_MODEL: &str = "deepseekv4.1-flash-1017";

#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub enabled: bool,
    /// The caller turned the audit stage off (`--no-llm`), as opposed to no key being set.
    pub disabled_by_caller: bool,
    pub base_url: String,
    pub api_key: Option<String>,
    pub model: String,
    pub temperature: f64,
    pub max_slices: usize,
    pub timeout_secs: u64,
    /// Sent only to Sarvam chat models. `None` omits the field.
    pub reasoning_effort: Option<String>,
    /// Sent only to Sarvam chat models. `None` omits the field.
    pub max_tokens: Option<u32>,
    /// Text overrides for the prompts this auditor sends; every `None` field
    /// keeps the built-in default (see [`crate::prompts`]).
    pub prompts: crate::prompts::LlmPromptTexts,
}

impl LlmConfig {
    fn disabled() -> Self {
        Self {
            enabled: false,
            disabled_by_caller: true,
            base_url: String::new(),
            api_key: None,
            model: String::new(),
            temperature: 0.0,
            max_slices: 0,
            timeout_secs: 60,
            reasoning_effort: None,
            max_tokens: None,
            prompts: crate::prompts::LlmPromptTexts::default(),
        }
    }

    /// Resolve the generative auditor from CLI flags and `.env` / environment variables:
    /// - `LLM_BASE_URL` (default `https://api.sarvam.ai/v2`)
    /// - `LLM_API_KEY` / `ANTIBLUFF_LLM_API_KEY` / `SARVAM_API_KEY` (`--llm-key` overrides all)
    /// - `LLM_MODEL` (default `deepseekv4.1-flash-1017`)
    /// - `LLM_TEMPERATURE`
    /// - `LLM_MAX_SLICES`
    /// - `LLM_TIMEOUT_SECS`
    /// - `LLM_REASONING_EFFORT`, `LLM_MAX_TOKENS` (default `none` and `8192`)
    pub fn from_env_or_flags(
        disabled: bool,
        base_url_override: Option<&str>,
        api_key_override: Option<&str>,
        model_override: Option<&str>,
        temperature_override: Option<f64>,
    ) -> Self {
        if disabled {
            return Self::disabled();
        }

        let raw_url = base_url_override
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| non_empty_env("LLM_BASE_URL"))
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_BASE_URL"))
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());

        let base_url = normalize_chat_completions_url(&raw_url);
        let sarvam = is_sarvam_url(&base_url);

        let api_key = api_key_override
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| non_empty_env("LLM_API_KEY"))
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_API_KEY"))
            .or_else(|| non_empty_env("SARVAM_API_KEY"));

        let model = model_override
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| non_empty_env("LLM_MODEL"))
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_MODEL"))
            .unwrap_or_else(|| DEFAULT_MODEL.to_string());

        let temperature = temperature_override
            .or_else(|| {
                non_empty_env("LLM_TEMPERATURE")
                    .or_else(|| non_empty_env("ANTIBLUFF_LLM_TEMPERATURE"))
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .unwrap_or(0.0);

        let max_slices = non_empty_env("LLM_MAX_SLICES")
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_MAX_SLICES"))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(6);

        let timeout_secs = non_empty_env("LLM_TIMEOUT_SECS")
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_TIMEOUT_SECS"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(120);

        let is_local = is_loopback(&base_url);
        let enabled = api_key.is_some() || is_local;

        let explicit_effort =
            non_empty_env("LLM_REASONING_EFFORT").filter(|v| !v.eq_ignore_ascii_case("default"));
        let explicit_max_tokens = non_empty_env("LLM_MAX_TOKENS")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n > 0);
        let (reasoning_effort, max_tokens) = if sarvam {
            (
                Some(explicit_effort.unwrap_or_else(|| "none".to_string())),
                Some(explicit_max_tokens.unwrap_or(8192)),
            )
        } else {
            (explicit_effort, explicit_max_tokens)
        };

        Self {
            enabled,
            disabled_by_caller: false,
            base_url,
            api_key,
            model,
            temperature,
            max_slices,
            timeout_secs,
            reasoning_effort,
            max_tokens,
            prompts: crate::prompts::LlmPromptTexts::default(),
        }
    }

    /// Resolve the generative auditor from explicit settings — the way a desktop app
    /// configures it from its own UI. No environment variable is read; every value comes
    /// from the caller. URL normalization, the Sarvam chat-model defaults and the
    /// localhost-without-a-key rule are applied exactly as in [`Self::from_env_or_flags`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_settings(
        disabled: bool,
        base_url: &str,
        api_key: Option<&str>,
        model: &str,
        temperature: f64,
        max_slices: usize,
        timeout_secs: u64,
        reasoning_effort: Option<&str>,
        max_tokens: Option<u32>,
    ) -> Self {
        if disabled {
            return Self::disabled();
        }

        let raw_url = if base_url.trim().is_empty() {
            DEFAULT_BASE_URL
        } else {
            base_url.trim()
        };
        let base_url = normalize_chat_completions_url(raw_url);
        let sarvam = is_sarvam_url(&base_url);

        let api_key = api_key
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(str::to_string);

        let model = if model.trim().is_empty() {
            DEFAULT_MODEL
        } else {
            model.trim()
        };

        let temperature = if temperature.is_finite() {
            temperature
        } else {
            0.0
        };
        let max_slices = max_slices.max(1);
        let timeout_secs = timeout_secs.max(1);

        let is_local = is_loopback(&base_url);
        let enabled = api_key.is_some() || is_local;

        let explicit_effort = reasoning_effort
            .map(str::trim)
            .filter(|effort| !effort.is_empty() && !effort.eq_ignore_ascii_case("default"))
            .map(str::to_string);
        let explicit_max_tokens = max_tokens.filter(|&tokens| tokens > 0);
        let (reasoning_effort, max_tokens) = if sarvam {
            (
                Some(explicit_effort.unwrap_or_else(|| "none".to_string())),
                Some(explicit_max_tokens.unwrap_or(8192)),
            )
        } else {
            (explicit_effort, explicit_max_tokens)
        };

        Self {
            enabled,
            disabled_by_caller: false,
            base_url,
            api_key,
            model: model.to_string(),
            temperature,
            max_slices,
            timeout_secs,
            reasoning_effort,
            max_tokens,
            prompts: crate::prompts::LlmPromptTexts::default(),
        }
    }

    /// Attach prompt-text overrides. Every field left `None` keeps the
    /// built-in default; see [`crate::prompts`].
    pub fn with_prompts(mut self, prompts: crate::prompts::LlmPromptTexts) -> Self {
        self.prompts = prompts;
        self
    }

    pub fn provider_description(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let sarvam = match (&self.reasoning_effort, self.max_tokens) {
            (Some(effort), Some(max_tokens)) => {
                format!(" reasoning={effort} max_tokens={max_tokens}")
            }
            (Some(effort), None) => format!(" reasoning={effort}"),
            (None, Some(max_tokens)) => format!(" max_tokens={max_tokens}"),
            (None, None) => String::new(),
        };
        Some(format!(
            "model={} temp={}{sarvam} @ {}",
            self.model, self.temperature, self.base_url
        ))
    }
}
