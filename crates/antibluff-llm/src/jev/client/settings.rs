//! Explicit settings constructor and builder methods for [`JevConfig`].

use super::super::questions::{
    JevQuestionArrangement, DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS, MAX_PARTS, PART_CHARS,
};
use super::config::{
    JevConfig, JevProtocol, DEFAULT_BASE_URL, DEFAULT_CHAT_BASE_URL, DEFAULT_MODEL,
};
use crate::auditor::normalize_chat_completions_url;
use crate::prompts::{ContextTextOverrides, JevQuestionOverrides};

impl JevConfig {
    /// Resolve the configuration from explicit settings, the way a desktop app configures
    /// the auditor from its own UI — no environment variable is read.
    #[allow(clippy::too_many_arguments)]
    pub fn from_settings(
        enabled: bool,
        base_url: impl Into<String>,
        api_key: Option<String>,
        model: impl Into<String>,
        temperature: f64,
        concurrency: usize,
        max_slices: usize,
        sweep_budget_chars: usize,
        timeout_secs: u64,
        round_timeout_secs: u64,
        corroborate_static_above: f64,
        corroborate_manifest_above: f64,
        corroborate_llm_above: f64,
        overrule_static: bool,
    ) -> Self {
        let fraction = |value: f64, default: f64| {
            if value.is_finite() && value >= 0.0 {
                value
            } else {
                default
            }
        };
        let url = base_url.into();
        let base_url = if url.trim().is_empty() {
            DEFAULT_BASE_URL.to_string()
        } else {
            url
        };
        let model = model.into();
        let model = if model.trim().is_empty() {
            DEFAULT_MODEL.to_string()
        } else {
            model
        };
        Self {
            enabled,
            base_url,
            api_key: api_key.filter(|key| !key.trim().is_empty()),
            model,
            temperature: if temperature.is_finite() {
                temperature
            } else {
                0.0
            },
            concurrency: concurrency.max(1),
            max_slices,
            part_chars: PART_CHARS,
            max_prompt_tokens: DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS,
            max_parts: MAX_PARTS,
            sweep_budget_chars,
            sweep_max_files: 24,
            hybrid_agent_broad_floor: 0.15,
            timeout_secs: timeout_secs.max(1),
            round_timeout_secs: round_timeout_secs.max(1),
            corroborate_static_above: fraction(corroborate_static_above, 0.45),
            corroborate_manifest_above: fraction(corroborate_manifest_above, 0.45),
            corroborate_llm_above: fraction(corroborate_llm_above, 0.4),
            overrule_static,
            question_overrides: JevQuestionOverrides::new(),
            question_arrangement: JevQuestionArrangement::default(),
            context: ContextTextOverrides::default(),
            protocol: JevProtocol::SystemOne,
            chat_system_prompt: None,
        }
    }

    /// Select the wire protocol the Jev endpoint speaks. Selecting the chat
    /// protocol while the endpoint is blank or still the SystemOne default
    /// re-targets OpenAI.
    pub fn with_protocol(mut self, protocol: JevProtocol) -> Self {
        if protocol == JevProtocol::OpenAiChat
            && (self.base_url.trim().is_empty() || self.base_url == DEFAULT_BASE_URL)
        {
            self.base_url = DEFAULT_CHAT_BASE_URL.to_string();
        }
        if protocol == JevProtocol::OpenAiChat
            && self.max_prompt_tokens == DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS
        {
            self.max_prompt_tokens = 0;
        }
        self.protocol = protocol;
        self
    }

    /// Override the chat protocol's system prompt. Blank keeps the calibrated
    /// default; the placeholder `{questions}` is where the question definitions
    /// are rendered. Ignored by the SystemOne protocol.
    pub fn with_chat_prompt(mut self, system_prompt: Option<String>) -> Self {
        self.chat_system_prompt = system_prompt;
        self
    }

    /// The URL chat-protocol requests go to: the configured base URL with the
    /// chat-completions path normalized onto it, or OpenAI's endpoint when blank.
    pub(crate) fn chat_url(&self) -> String {
        let base = if self.base_url.trim().is_empty() {
            DEFAULT_CHAT_BASE_URL
        } else {
            self.base_url.trim()
        };
        normalize_chat_completions_url(base)
    }

    /// Attach per-question wording overrides (empty = the calibrated set).
    pub fn with_questions(mut self, question_overrides: JevQuestionOverrides) -> Self {
        self.question_overrides = question_overrides;
        self
    }

    /// Attach the question set's arrangement — order, disabled ids, renamed
    /// and custom questions.
    pub fn with_arrangement(mut self, arrangement: JevQuestionArrangement) -> Self {
        self.question_arrangement = arrangement;
        self
    }

    /// Attach overrides for the context prose the package facts are built from.
    pub fn with_context(mut self, context: ContextTextOverrides) -> Self {
        self.context = context;
        self
    }

    /// Override the maximum character count per code chunk sent to Jev (clamped to `>= 400`).
    pub fn with_part_chars(mut self, part_chars: usize) -> Self {
        self.part_chars = part_chars.max(400);
        self
    }

    /// Override the soft pre-flight prompt token budget (`0` disables proactive token-density
    /// sizing; positive values are clamped to `>= 256`).
    pub fn with_max_prompt_tokens(mut self, max_prompt_tokens: usize) -> Self {
        self.max_prompt_tokens = if max_prompt_tokens == 0 {
            0
        } else {
            max_prompt_tokens.max(256)
        };
        self
    }

    /// Override the maximum number of files audited in Round 2 (`0` = unlimited).
    pub fn with_sweep_max_files(mut self, max_files: usize) -> Self {
        self.sweep_max_files = max_files;
        self
    }

    /// Override the `hybrid` broad-score floor below which undecided packages fall back
    /// to single-shot `LlmAuditor` instead of multi-turn `AgentAuditor` (`0.0` = disabled).
    pub fn with_hybrid_agent_broad_floor(mut self, floor: f64) -> Self {
        if floor.is_finite() && floor >= 0.0 {
            self.hybrid_agent_broad_floor = floor;
        }
        self
    }
}
