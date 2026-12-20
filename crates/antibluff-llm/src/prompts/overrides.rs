//! Override types for prompt templates, context prose, and Jev questions.

use super::context::{default_trust_model, trust_model_key, PROJECT_TYPES};
use antibluff_core::Ecosystem;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `Some(text)` unless the value is absent, empty, or blank.
pub fn non_blank(value: Option<&String>) -> Option<&str> {
    value
        .map(|text| text.trim())
        .filter(|text| !text.is_empty())
}

/// Text overrides for the inferred project types, keyed by
/// [`PROJECT_TYPES`] key. Also the authoring schema of a detection skill's
/// `context.json` entries (see `antibluff-skills`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectTypeTexts {
    /// The "Inferred Project Type" label.
    pub label: Option<String>,
    /// The "Expected Work of Project" prose.
    pub expected_work: Option<String>,
}

/// Overrides for the context prose both auditors read. Empty maps mean the
/// built-in defaults. `Serialize`/`Deserialize` make the whole shape the
/// authoring schema of a detection skill's `context.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContextTextOverrides {
    /// Ecosystem key (see [`trust_model_key`]) → trust-model line.
    pub trust_models: BTreeMap<String, String>,
    /// Project-type key → label / expected work.
    pub project_types: BTreeMap<String, ProjectTypeTexts>,
}

impl ContextTextOverrides {
    /// The trust-model line for an ecosystem: the override when one is set,
    /// the calibrated default otherwise.
    pub fn trust_model(&self, ecosystem: Ecosystem) -> String {
        non_blank(self.trust_models.get(trust_model_key(ecosystem)))
            .unwrap_or_else(|| default_trust_model(ecosystem))
            .to_string()
    }

    /// The `(label, expected work)` pair for an inferred project type: the
    /// override when one is set, the calibrated default otherwise. An unknown
    /// key falls back to the general type, the same way inference does.
    pub fn project_type(&self, key: &str) -> (String, String) {
        let defaults = PROJECT_TYPES
            .iter()
            .find(|(k, ..)| *k == key)
            .or_else(|| PROJECT_TYPES.iter().find(|(k, ..)| *k == "general"))
            .map(|(_, label, work)| (*label, *work))
            .expect("the catalog always has the general type");
        let override_texts = self.project_types.get(key);
        let label = override_texts
            .and_then(|texts| non_blank(texts.label.as_ref()))
            .unwrap_or(defaults.0)
            .to_string();
        let expected_work = override_texts
            .and_then(|texts| non_blank(texts.expected_work.as_ref()))
            .unwrap_or(defaults.1)
            .to_string();
        (label, expected_work)
    }
}

/// Text overrides for the generative auditor's prompt pair and request
/// templates. Every `None` field keeps the built-in default.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LlmPromptTexts {
    /// The system half of the prompt pair.
    pub system_prompt: Option<String>,
    /// The user prompt's opening lines.
    pub user_header_template: Option<String>,
    /// The per-slice block.
    pub slice_template: Option<String>,
    /// The project-context wrapper.
    pub context_block_template: Option<String>,
    /// The shared context prose.
    pub context: ContextTextOverrides,
}

/// Text overrides for one Jev question. Every `None` field keeps the
/// calibrated default. `Serialize`/`Deserialize` make the type the authoring
/// schema of a detection skill's `questions.json` (see `antibluff-skills`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct JevQuestionTexts {
    pub instructions: Option<String>,
    pub yes: Option<String>,
    pub no: Option<String>,
    /// For a question asked under a changed title: the built-in id its
    /// answer keeps feeding, so a rename stays cosmetic on the wire. Absent
    /// for unrenamed built-ins and for custom questions.
    pub maps_to: Option<String>,
}

/// Per-question wording overrides, keyed by the id the question is asked
/// under. Question ids and their order never change by themselves — only the
/// arrangement does (see [`crate::jev::questions`]).
pub type JevQuestionOverrides = BTreeMap<String, JevQuestionTexts>;
