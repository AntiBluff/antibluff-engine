//! Protocol selection and environment-driven configuration for Jev.

use super::super::questions::{
    JevQuestionArrangement, DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS, MAX_PARTS, PART_CHARS,
};
pub(crate) use crate::auditor::is_loopback;
use crate::auditor::non_empty_env as env;
use crate::prompts::{ContextTextOverrides, JevQuestionOverrides};

pub(super) const DEFAULT_BASE_URL: &str = "https://api.sarvam.ai/v2/systemone";
/// Sarvam Prism. The decision cuts were tuned on TypeSafe `jev-1.14.0`; this default does not retune them.
pub(super) const DEFAULT_MODEL: &str = "sarvam-prism";
/// OpenAI's chat-completions endpoint, the default base URL of the chat
/// protocol when the caller set none.
pub(super) const DEFAULT_CHAT_BASE_URL: &str = "https://api.openai.com/v1";

/// The wire protocol the Jev questioner speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JevProtocol {
    /// Sarvam TypeSafe System One: the native `{model, state, questions}`
    /// request and per-question `{"noul": p}` answers every measurement was
    /// made against. The default.
    #[default]
    SystemOne,
    /// Any OpenAI-compatible chat-completions endpoint: OpenAI, OpenRouter,
    /// Groq, a local Ollama — the same question set rendered as a chat exchange.
    OpenAiChat,
}

impl JevProtocol {
    /// Parse a settings/env value: `systemone` (or anything unrecognized) is
    /// the calibrated native protocol, `openai` selects the chat protocol.
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "openai" | "openai-chat" | "chat" | "chat-completions" => Self::OpenAiChat,
            _ => Self::SystemOne,
        }
    }

    /// The name as settings and the environment carry it.
    pub fn as_name(&self) -> &'static str {
        match self {
            Self::SystemOne => "systemone",
            Self::OpenAiChat => "openai",
        }
    }
}

#[derive(Debug, Clone)]
pub struct JevConfig {
    pub enabled: bool,
    pub base_url: String,
    pub api_key: Option<String>,
    pub model: String,
    /// Sampling temperature the chat protocol sends with each request; 0.0 is deterministic.
    pub temperature: f64,
    /// Requests in flight at once, across every scan that shares this auditor.
    pub concurrency: usize,
    /// Slices sent in the first round, picked as the generative auditor picks its own.
    pub max_slices: usize,
    /// Maximum characters per code part sent in one Jev request (default `PART_CHARS` = 6000).
    pub part_chars: usize,
    /// Soft pre-flight prompt token budget per Jev request (`0` disables proactive token-density
    /// sizing). Defaults to `DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS` (1900) for `systemone` and `0`
    /// for `openai` chat endpoints.
    pub max_prompt_tokens: usize,
    /// Maximum parts sent per unit (default `MAX_PARTS` = 100).
    pub max_parts: usize,
    /// Characters of unsliced files sent per package in the second round. 0 turns it off.
    pub sweep_budget_chars: usize,
    /// Maximum number of unsliced files sent in the second round. 0 means unlimited.
    pub sweep_max_files: usize,
    /// Minimum `malicious_overall` broad score required before `hybrid` mode escalates an
    /// undecided package to the multi-turn `AgentAuditor` when the single-shot `LlmAuditor`
    /// is available. Below this floor, `hybrid` falls back to single-shot `LlmAuditor`.
    /// 0.0 disables the floor and always escalates to the agent.
    pub hybrid_agent_broad_floor: f64,
    pub timeout_secs: u64,
    /// Longest one round of one package may take, waiting for a free slot included.
    pub round_timeout_secs: u64,
    /// Broad-answer floor for static code/binary corroboration. 1.0+ turns it off.
    pub corroborate_static_above: f64,
    /// Broad-answer floor for manifest finding corroboration.
    pub corroborate_manifest_above: f64,
    /// Broad-answer floor for low-confidence generative auditor corroboration.
    pub corroborate_llm_above: f64,
    /// Whether Jev may overrule a heuristic finding about code it read and judged benign.
    pub overrule_static: bool,
    /// Per-question wording overrides, keyed by the id the question is asked under.
    pub question_overrides: JevQuestionOverrides,
    /// How the question set is arranged — order, disabled ids, renamed and custom questions.
    pub question_arrangement: JevQuestionArrangement,
    /// Overrides for the context prose the package facts are built from.
    pub context: ContextTextOverrides,
    /// The wire protocol the endpoint speaks.
    pub protocol: JevProtocol,
    /// The chat protocol's system prompt; `None` keeps the calibrated default.
    pub chat_system_prompt: Option<String>,
}

impl JevConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            base_url: DEFAULT_BASE_URL.to_string(),
            api_key: None,
            model: DEFAULT_MODEL.to_string(),
            temperature: 0.0,
            concurrency: 1,
            max_slices: 0,
            part_chars: PART_CHARS,
            max_prompt_tokens: DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS,
            max_parts: MAX_PARTS,
            sweep_budget_chars: 0,
            sweep_max_files: 0,
            hybrid_agent_broad_floor: 0.15,
            timeout_secs: 60,
            round_timeout_secs: 300,
            corroborate_static_above: 0.45,
            corroborate_manifest_above: 0.45,
            corroborate_llm_above: 0.4,
            overrule_static: false,
            question_overrides: JevQuestionOverrides::new(),
            question_arrangement: JevQuestionArrangement::default(),
            context: ContextTextOverrides::default(),
            protocol: JevProtocol::SystemOne,
            chat_system_prompt: None,
        }
    }

    /// Resolve the configuration from `.env` / environment variables.
    /// `mode_override` wins over `ANTIBLUFF_AUDITOR`. `disabled` turns the whole audit stage off.
    pub fn from_env_or_flags(disabled: bool, mode_override: Option<&str>) -> Self {
        if disabled {
            return Self::disabled();
        }
        let mode = mode_override
            .map(str::to_string)
            .or_else(|| env("ANTIBLUFF_AUDITOR"))
            .map(|m| m.to_ascii_lowercase());
        let protocol = env("JEV_PROTOCOL")
            .map(|value| JevProtocol::from_name(&value))
            .unwrap_or_default();
        let base_url = match env("JEV_BASE_URL") {
            Some(url) => url,
            None if protocol == JevProtocol::OpenAiChat => DEFAULT_CHAT_BASE_URL.to_string(),
            None => DEFAULT_BASE_URL.to_string(),
        };
        let api_key = env("JEV_API_KEY")
            .or_else(|| env("SARVAM_API_KEY"))
            .or_else(|| {
                (protocol == JevProtocol::OpenAiChat)
                    .then(|| env("OPENAI_API_KEY"))
                    .flatten()
            });
        let keyless_local = is_loopback(&base_url) && api_key.is_none();
        let enabled = match mode.as_deref() {
            Some("openai") | Some("agent") => false,
            Some("jev") | Some("hybrid") => {
                if api_key.is_none() && !keyless_local {
                    tracing::warn!(
                        "auditor mode `{}` was requested but no API key is set; using the generative auditor",
                        mode.as_deref().unwrap_or("jev")
                    );
                }
                api_key.is_some() || keyless_local
            }
            Some(other) => {
                tracing::warn!(
                    "unknown auditor mode `{other}` (expected `jev`, `openai`, `agent`, or `hybrid`); ignoring it"
                );
                api_key.is_some() || keyless_local
            }
            None => api_key.is_some() || keyless_local,
        };
        let number = |key: &str| env(key).and_then(|v| v.parse::<u64>().ok());
        let fraction = |key: &str, default: f64| {
            env(key)
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v >= 0.0)
                .unwrap_or(default)
        };
        Self {
            enabled,
            base_url,
            api_key,
            model: env("JEV_MODEL").unwrap_or_else(|| DEFAULT_MODEL.to_string()),
            temperature: env("JEV_TEMPERATURE")
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|t| t.is_finite() && (0.0..=2.0).contains(t))
                .unwrap_or(0.0),
            concurrency: number("JEV_CONCURRENCY").unwrap_or(8).max(1) as usize,
            max_slices: number("JEV_MAX_SLICES")
                .or_else(|| number("LLM_MAX_SLICES"))
                .or_else(|| number("ANTIBLUFF_LLM_MAX_SLICES"))
                .unwrap_or(6) as usize,
            part_chars: number("JEV_PART_CHARS")
                .map(|n| (n as usize).max(400))
                .unwrap_or(PART_CHARS),
            max_prompt_tokens: match number("JEV_MAX_PROMPT_TOKENS") {
                Some(0) => 0,
                Some(n) => (n as usize).max(256),
                None if protocol == JevProtocol::SystemOne => DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS,
                None => 0,
            },
            max_parts: number("JEV_MAX_PARTS")
                .map(|n| (n as usize).max(2))
                .unwrap_or(MAX_PARTS),
            sweep_budget_chars: number("JEV_SWEEP_BUDGET_CHARS").unwrap_or(600_000) as usize,
            sweep_max_files: number("JEV_SWEEP_MAX_FILES").unwrap_or(24) as usize,
            hybrid_agent_broad_floor: fraction("JEV_HYBRID_AGENT_BROAD_FLOOR", 0.15),
            timeout_secs: number("JEV_TIMEOUT_SECS").unwrap_or(90).max(1),
            round_timeout_secs: number("JEV_ROUND_TIMEOUT_SECS").unwrap_or(300).max(1),
            corroborate_static_above: fraction("JEV_CORROBORATE_STATIC_ABOVE", 0.45),
            corroborate_manifest_above: fraction("JEV_CORROBORATE_MANIFEST_ABOVE", 0.45),
            corroborate_llm_above: fraction("JEV_CORROBORATE_LLM_ABOVE", 0.4),
            overrule_static: env("JEV_OVERRULE_STATIC").is_none_or(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "off" | "no"
                )
            }),
            question_overrides: JevQuestionOverrides::new(),
            question_arrangement: JevQuestionArrangement::default(),
            context: ContextTextOverrides::default(),
            protocol,
            chat_system_prompt: None,
        }
    }

    pub fn provider_description(&self) -> Option<String> {
        self.enabled.then(|| {
            let protocol = match self.protocol {
                JevProtocol::SystemOne => "",
                JevProtocol::OpenAiChat => " (chat protocol)",
            };
            format!("model={} @ {}{protocol}", self.model, self.base_url)
        })
    }
}
