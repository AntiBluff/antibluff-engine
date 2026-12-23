//! Configuration for the agentic auditor.

use super::skills::AgentSkills;
use crate::auditor::{is_loopback, is_sarvam_url, non_empty_env, normalize_chat_completions_url};

pub(crate) const DEFAULT_CONTEXT_CHAR_BUDGET: usize = 48_000;
const MIN_CONTEXT_CHAR_BUDGET: usize = 8_000;
const SARVAM_DEFAULT_MAX_TOKENS: u32 = 8192;

/// Configuration for the agentic auditor. Endpoint resolution mirrors
/// [`crate::LlmConfig`] (`AGENT_*` → `LLM_*` → defaults) so one set of env knobs can
/// drive the whole Stage 4; the loop budgets are agent-specific.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub enabled: bool,
    /// The caller turned Stage 4 off (`--no-llm`), as opposed to "no key configured".
    pub disabled_by_caller: bool,
    pub base_url: String,
    pub api_key: Option<String>,
    pub model: String,
    pub temperature: f64,
    /// Per-request timeout.
    pub timeout_secs: u64,
    /// Whole-loop wall-clock budget.
    pub total_timeout_secs: u64,
    /// Assistant turns before the loop is stopped.
    pub max_rounds: usize,
    /// Tool executions before the toolset starts answering "budget exhausted".
    pub max_tool_calls: usize,
    /// `max_tokens` sent to Sarvam-style endpoints; `None` omits the field.
    pub max_tokens: Option<u32>,
    /// Sent only to reasoning models that require it with tools (e.g. `none`);
    /// `None` omits the field — a 400 that names `reasoning_effort` retries with `none`.
    pub reasoning_effort: Option<String>,
    /// Text override for the system prompt; `None` keeps the built-in default.
    pub system_prompt: Option<String>,
    /// Whether to run a 1-turn fresh-context Disprover pass on `Flagged` findings
    /// when no hard static invariant already blocks the package (default: `true`).
    pub enable_disprover: bool,
    /// Approximate character budget for the conversation transcript before older
    /// tool outputs are deterministically compacted (default: `48_000`).
    pub context_char_budget: usize,
    /// The user-authored detection skills the agentic auditor may consult
    /// (`--skills-dir`, the app's skills folder). Empty keeps the calibrated
    /// no-skills prompts; the catalog travels to the engine's toolset, which
    /// serves bodies through the `load_skill` tool.
    pub skills: AgentSkills,
}

impl AgentConfig {
    /// Disabled placeholder used when the caller turned Stage 4 off.
    fn disabled() -> Self {
        Self {
            enabled: false,
            disabled_by_caller: true,
            base_url: String::new(),
            api_key: None,
            model: String::new(),
            temperature: 0.0,
            timeout_secs: 60,
            total_timeout_secs: 300,
            max_rounds: 0,
            max_tool_calls: 0,
            max_tokens: None,
            reasoning_effort: None,
            system_prompt: None,
            enable_disprover: true,
            context_char_budget: DEFAULT_CONTEXT_CHAR_BUDGET,
            skills: AgentSkills::default(),
        }
    }

    /// Resolve from `.env`/environment plus CLI overrides, the same conventions
    /// [`crate::LlmConfig`] follows. `mode_override` is the `--auditor` flag; the
    /// agent only enables when the resolved auditor mode is `agent`.
    pub fn from_env_or_flags(disabled: bool, mode_override: Option<&str>) -> Self {
        if disabled {
            return Self::disabled();
        }
        let mode = mode_override
            .map(str::to_string)
            .or_else(|| non_empty_env("ANTIBLUFF_AUDITOR"))
            .map(|m| m.to_ascii_lowercase());
        if !matches!(mode.as_deref(), Some("agent" | "hybrid")) {
            return Self::disabled();
        }
        let base_url = non_empty_env("AGENT_BASE_URL")
            .or_else(|| non_empty_env("ANTIBLUFF_AGENT_BASE_URL"))
            .or_else(|| non_empty_env("LLM_BASE_URL"))
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_BASE_URL"))
            .unwrap_or_else(|| "https://api.openai.com/v1".to_string());
        let base_url = normalize_chat_completions_url(&base_url);
        let api_key = non_empty_env("AGENT_API_KEY")
            .or_else(|| non_empty_env("ANTIBLUFF_AGENT_API_KEY"))
            .or_else(|| non_empty_env("LLM_API_KEY"))
            .or_else(|| non_empty_env("ANTIBLUFF_LLM_API_KEY"))
            .or_else(|| non_empty_env("OPENAI_API_KEY"))
            .or_else(|| non_empty_env("SARVAM_API_KEY"));
        let keyless_local = api_key.is_none() && is_loopback(&base_url);
        if api_key.is_none() && !keyless_local {
            tracing::warn!(
                "auditor mode `agent` was requested but no AGENT_API_KEY / LLM_API_KEY / \
                 OPENAI_API_KEY / SARVAM_API_KEY is set and the endpoint is not loopback; \
                 Stage 4 falls back to the other auditors"
            );
        }
        let number = |key: &str| non_empty_env(key).and_then(|v| v.trim().parse::<u64>().ok());
        let model = non_empty_env("AGENT_MODEL")
            .or_else(|| non_empty_env("LLM_MODEL"))
            .unwrap_or_else(|| "gpt-4o".to_string());
        let temperature = non_empty_env("AGENT_TEMPERATURE")
            .or_else(|| non_empty_env("LLM_TEMPERATURE"))
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|t| t.is_finite() && (0.0..=2.0).contains(t))
            .unwrap_or(0.0);
        let reasoning_effort = non_empty_env("AGENT_REASONING_EFFORT")
            .or_else(|| non_empty_env("LLM_REASONING_EFFORT"))
            .filter(|v| !v.eq_ignore_ascii_case("default"));
        let max_tokens = is_sarvam_url(&base_url).then_some(SARVAM_DEFAULT_MAX_TOKENS);
        let enable_disprover = non_empty_env("AGENT_DISPROVER")
            .map(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "off" | "no"
                )
            })
            .unwrap_or(true);
        let context_char_budget = number("AGENT_CONTEXT_CHAR_BUDGET")
            .unwrap_or(DEFAULT_CONTEXT_CHAR_BUDGET as u64)
            .max(MIN_CONTEXT_CHAR_BUDGET as u64) as usize;
        Self {
            enabled: api_key.is_some() || keyless_local,
            disabled_by_caller: false,
            base_url,
            api_key,
            model,
            temperature,
            timeout_secs: number("AGENT_TIMEOUT_SECS")
                .or_else(|| number("LLM_TIMEOUT_SECS"))
                .unwrap_or(120)
                .max(1),
            total_timeout_secs: number("AGENT_TOTAL_TIMEOUT_SECS").unwrap_or(600).max(1),
            max_rounds: number("AGENT_MAX_ROUNDS").unwrap_or(16).max(1) as usize,
            max_tool_calls: number("AGENT_MAX_TOOL_CALLS").unwrap_or(24) as usize,
            max_tokens,
            reasoning_effort,
            system_prompt: None,
            enable_disprover,
            context_char_budget,
            skills: AgentSkills::default(),
        }
    }

    /// Explicit settings for embedders that configure without environment variables
    /// (the [`crate::LlmConfig::from_settings`] pattern).
    #[allow(clippy::too_many_arguments)]
    pub fn from_settings(
        disabled: bool,
        base_url: &str,
        api_key: Option<&str>,
        model: &str,
        temperature: f64,
        timeout_secs: u64,
        total_timeout_secs: u64,
        max_rounds: usize,
        max_tool_calls: usize,
    ) -> Self {
        if disabled {
            return Self::disabled();
        }
        let base_url = normalize_chat_completions_url(base_url);
        let keyless_local = api_key.is_none() && is_loopback(&base_url);
        let max_tokens = is_sarvam_url(&base_url).then_some(SARVAM_DEFAULT_MAX_TOKENS);
        let temperature = if temperature.is_finite() {
            temperature.clamp(0.0, 2.0)
        } else {
            0.0
        };
        Self {
            enabled: api_key.is_some() || keyless_local,
            disabled_by_caller: false,
            base_url,
            api_key: api_key.map(str::to_string),
            model: model.to_string(),
            temperature,
            timeout_secs: timeout_secs.max(1),
            total_timeout_secs: total_timeout_secs.max(1),
            max_rounds: max_rounds.max(1),
            max_tool_calls,
            max_tokens,
            reasoning_effort: None,
            system_prompt: None,
            enable_disprover: true,
            context_char_budget: DEFAULT_CONTEXT_CHAR_BUDGET,
            skills: AgentSkills::default(),
        }
    }

    /// Override the built-in system prompt (the `JevConfig::with_chat_prompt`
    /// pattern: calibration text, measured on the eval cohorts).
    pub fn with_system_prompt(mut self, prompt: Option<String>) -> Self {
        self.system_prompt = prompt;
        self
    }

    /// Enable or disable the 1-turn fresh-context disprover pass on `Flagged` findings.
    pub fn with_disprover(mut self, enabled: bool) -> Self {
        self.enable_disprover = enabled;
        self
    }

    /// Set the transcript character budget for deterministic context compaction.
    pub fn with_context_char_budget(mut self, budget: usize) -> Self {
        self.context_char_budget = budget.max(MIN_CONTEXT_CHAR_BUDGET);
        self
    }

    /// Attach the user-authored detection-skill catalog: the referral context
    /// gains the catalog section, the toolset advertises `load_skill`, and the
    /// replay epoch folds in the catalog digest.
    pub fn with_skills(mut self, skills: AgentSkills) -> Self {
        self.skills = skills;
        self
    }

    /// One-line provider description for the report's `llm_provider` field.
    pub fn provider_description(&self) -> Option<String> {
        self.enabled
            .then(|| format!("agent: {} via {}", self.model, self.base_url))
    }
}
