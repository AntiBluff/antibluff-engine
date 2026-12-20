//! Toolset trait, context, outcome, and `finish` contract types for the agentic auditor.

use crate::auditor::extract_json_object;
use antibluff_core::{Finding, TokenSpend};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The engine-side half of the agentic auditor: the tools the model can call.
/// Implementations must be read-only with respect to the scanned artifact and must
/// resolve every model-supplied path through the artifact inventory (never a blind
/// join). The `finish` tool never reaches this trait — the loop owns it.
pub trait AgentToolset: Send + Sync {
    /// The OpenAI `tools` array (JSON) advertised to the model.
    fn tool_definitions(&self) -> Value;
    /// Execute one tool call. `Ok(value)` is serialized into the tool-role message;
    /// `Err(text)` is returned to the model as the tool result so it can route around
    /// the failure.
    fn execute(&self, name: &str, args: &Value) -> Result<Value, String>;

    /// Artifact-relative paths that must be investigated before a `Cleared` verdict
    /// is accepted (e.g. files cited by High/Critical clearable static findings).
    fn required_investigation_paths(&self) -> Vec<String> {
        Vec::new()
    }

    /// Deterministically verify that a model-reported finding is grounded in the
    /// artifact (path exists, quoted evidence appears in the file or decoded output).
    fn verify_reported_finding(&self, _finding: &AgentReportedFinding) -> Result<(), String> {
        Ok(())
    }

    /// Extract a bounded source-code window around `start_line..end_line` for the
    /// fresh-context disprover pass.
    fn extract_code_window(
        &self,
        _path: &str,
        _start_line: Option<usize>,
        _end_line: Option<usize>,
    ) -> Option<String> {
        None
    }

    /// Read a compact excerpt of the top-level package manifest for the disprover.
    fn read_top_manifest_excerpt(&self) -> Option<String> {
        None
    }
}

/// Package facts plus the engine-rendered referral summary. The summary carries the
/// static findings table, slice pointers, and the inventory digest — everything the
/// model needs to plan its investigation.
#[derive(Debug, Clone)]
pub struct AgentContext {
    pub package_name: String,
    pub package_version: String,
    pub ecosystem: String,
    pub trusted_provider: Option<String>,
    pub referral_summary: String,
    /// True when the package already carries a non-clearable hard invariant, so the
    /// fresh-context disprover can be skipped.
    pub has_hard_invariant: bool,
}

/// What the agentic audit concluded. The numbering mirrors the Jev outcome codes so
/// `timings["agent_outcome_code"]` reads the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentVerdict {
    /// Model answered benign: the engine lowers overridable heuristic findings.
    Cleared = 1,
    /// Model could not decide, or the loop never concluded: static findings stand.
    Uncertain = 2,
    /// Model answered malicious: its findings are appended as `AGENT-AUDIT-*`.
    Flagged = 3,
}

/// The terminal outcome of one agentic audit.
#[derive(Debug, Clone, Default)]
pub struct AgentAuditOutcome {
    /// `None` when the loop never concluded (API failure, budget exhaustion, no valid
    /// `finish`): the engine must keep every static finding at full strength.
    pub verdict: Option<AgentVerdict>,
    /// Model-reported findings, already converted to `AGENT-AUDIT-*` `Finding`s with
    /// the calibration caps applied. Empty unless the verdict is `Flagged`.
    pub findings: Vec<Finding>,
    pub summary: String,
    pub investigated_files: Vec<String>,
    pub tool_calls: usize,
    pub rounds: usize,
    /// Live API spend; a replay-cache hit reports zero.
    pub usage: TokenSpend,
    pub from_cache: bool,
    /// Per-tool-call trajectory metadata for tracing and FP/FN diagnosis.
    pub trace_calls: Vec<Value>,
    /// Why the loop terminated (`finish`, `finish_from_text`, `max_rounds`, `timeout`, etc.).
    pub termination_reason: String,
    /// Number of `Flagged` findings lowered by the fresh-context disprover pass.
    pub findings_disproved: usize,
}

/// The replay-cache value: the terminal outcome without the spend (cache hits are
/// free) and without the from-cache flag (it is set per lookup).
#[derive(Serialize, Deserialize)]
pub(super) struct CachedOutcome {
    pub(super) verdict: Option<AgentVerdict>,
    pub(super) findings: Vec<Finding>,
    pub(super) summary: String,
    pub(super) investigated_files: Vec<String>,
    pub(super) tool_calls: usize,
    pub(super) rounds: usize,
    #[serde(default)]
    pub(super) trace_calls: Vec<Value>,
    #[serde(default)]
    pub(super) termination_reason: String,
    #[serde(default)]
    pub(super) findings_disproved: usize,
}

/// One finding as the model reports it in its `finish` call. Every field is optional
/// and free-form: the conversion into a [`Finding`] maps and clamps.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentReportedFinding {
    pub classification: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub file_path: Option<String>,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub severity: Option<String>,
    pub confidence: Option<String>,
    pub evidence: Option<String>,
}

/// The arguments of the `finish` tool. A `verdict` that is not one of the three
/// known words, or a missing verdict, degrades to `Uncertain` — never to benign.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentFinish {
    pub verdict: Option<String>,
    pub summary: Option<String>,
    #[serde(default)]
    pub investigated_files: Vec<String>,
    #[serde(default)]
    pub findings: Vec<AgentReportedFinding>,
}

impl AgentFinish {
    /// Map the self-reported verdict word onto the outcome enum. Missing returns
    /// `None` (incomplete); any unrecognised word degrades to `Uncertain`.
    pub fn agent_verdict(&self) -> Option<AgentVerdict> {
        match self
            .verdict
            .as_deref()?
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "malicious" | "malicious_or_critical" | "flagged" => Some(AgentVerdict::Flagged),
            "benign" | "clean" | "cleared" => Some(AgentVerdict::Cleared),
            "uncertain" | "undecided" => Some(AgentVerdict::Uncertain),
            _ => Some(AgentVerdict::Uncertain),
        }
    }
}

pub(super) fn render_agent_user_message(context: &AgentContext) -> String {
    let mut message = format!(
        "Package: {}@{} ({})\nTrusted provider: {}\n\n",
        context.package_name,
        context.package_version,
        context.ecosystem,
        context
            .trusted_provider
            .as_deref()
            .unwrap_or("no (identity is not two-attribute verified)"),
    );
    message.push_str(&context.referral_summary);
    message.push_str(
        "\nInvestigate this package with your tools, then call `finish` with your verdict.",
    );
    message
}

/// Parse the `finish` tool's arguments (a JSON string). Anything unparseable degrades
/// to an empty `AgentFinish` — which is `Uncertain`, never benign.
pub(crate) fn parse_finish_args(raw: &str) -> AgentFinish {
    serde_json::from_str::<AgentFinish>(raw).unwrap_or_default()
}

/// Some models answer in prose instead of calling the tool; accept a fenced or bare
/// JSON object that carries a `verdict` field.
pub(crate) fn parse_finish_from_text(text: &str) -> Option<AgentFinish> {
    let object = extract_json_object(text)?;
    let parsed = serde_json::from_str::<AgentFinish>(object).ok()?;
    parsed.verdict.as_ref()?;
    Some(parsed)
}
