//! Terminal verdict resolution and pre-finish gate helpers for [`super::runner::AgentAuditor`].

use super::findings::build_agent_findings;
use super::gates::{check_cleared_coverage, validate_flagged_findings};
use super::types::{AgentAuditOutcome, AgentFinish, AgentToolset, AgentVerdict};
use antibluff_core::TokenSpend;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Accumulated mutable state of one agentic tool loop.
pub(super) struct LoopState {
    pub(super) spent: TokenSpend,
    pub(super) tool_calls_used: usize,
    pub(super) rounds: usize,
    pub(super) investigated: BTreeSet<String>,
    pub(super) trace_calls: Vec<Value>,
    pub(super) termination_reason: String,
}

impl Default for LoopState {
    fn default() -> Self {
        Self {
            spent: TokenSpend::default(),
            tool_calls_used: 0,
            rounds: 0,
            investigated: BTreeSet::new(),
            trace_calls: Vec::new(),
            termination_reason: String::from("max_rounds"),
        }
    }
}

/// Run the deterministic pre-finish gate on a `spawn_blocking` thread because
/// finding verification reads unpacked artifact files from disk.
pub(super) async fn gate_check_finish_async(
    toolset: Arc<dyn AgentToolset>,
    candidate: AgentFinish,
    investigated: BTreeSet<String>,
    tool_calls_used: usize,
) -> Option<String> {
    tokio::task::spawn_blocking(move || {
        gate_check_finish(toolset.as_ref(), &candidate, &investigated, tool_calls_used)
    })
    .await
    .unwrap_or_else(|e| Some(format!("verification gate panicked: {e}")))
}

fn gate_check_finish(
    toolset: &dyn AgentToolset,
    candidate: &AgentFinish,
    investigated: &BTreeSet<String>,
    tool_calls_used: usize,
) -> Option<String> {
    match candidate.agent_verdict() {
        Some(AgentVerdict::Cleared) => {
            check_cleared_coverage(toolset, investigated, tool_calls_used).err()
        }
        Some(AgentVerdict::Flagged) => {
            let (_, errors) = validate_flagged_findings(toolset, &candidate.findings);
            if errors.is_empty() {
                None
            } else {
                Some(format!(
                    "Cannot accept `finish`: reported finding(s) failed artifact verification: {}. \
                     Re-read the file(s) and quote exact code lines from `list_files` paths.",
                    errors.join("; ")
                ))
            }
        }
        _ => None,
    }
}

/// Resolve the final [`AgentAuditOutcome`], running finding verification on a
/// `spawn_blocking` thread so disk reads never block the Tokio executor.
pub(super) async fn finalize_outcome_async(
    toolset: Arc<dyn AgentToolset>,
    finish: Option<AgentFinish>,
    state: LoopState,
) -> AgentAuditOutcome {
    tokio::task::spawn_blocking(move || finalize_outcome(toolset.as_ref(), finish, state))
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("agentic finalize_outcome panicked: {e}");
            AgentAuditOutcome {
                termination_reason: "finalize_panic".to_string(),
                ..AgentAuditOutcome::default()
            }
        })
}

fn finalize_outcome(
    toolset: &dyn AgentToolset,
    finish: Option<AgentFinish>,
    mut state: LoopState,
) -> AgentAuditOutcome {
    let verdict_kind = finish.as_ref().and_then(AgentFinish::agent_verdict);
    let (summary, investigated_extra, reported) = match finish {
        Some(f) => (
            f.summary.unwrap_or_default(),
            f.investigated_files,
            f.findings,
        ),
        None => (String::new(), Vec::new(), Vec::new()),
    };

    let (verdict, findings) = match verdict_kind {
        None => (None, Vec::new()),
        Some(AgentVerdict::Uncertain) => (Some(AgentVerdict::Uncertain), Vec::new()),
        Some(AgentVerdict::Cleared) => {
            if check_cleared_coverage(toolset, &state.investigated, state.tool_calls_used).is_err()
            {
                tracing::warn!(
                    "agentic audit tried to clear without covering required files; degrading to Incomplete"
                );
                (None, Vec::new())
            } else {
                (Some(AgentVerdict::Cleared), Vec::new())
            }
        }
        Some(AgentVerdict::Flagged) => {
            let (grounded, errors) = validate_flagged_findings(toolset, &reported);
            if !errors.is_empty() {
                tracing::warn!(
                    "dropped {} ungrounded agent finding(s): {}",
                    errors.len(),
                    errors.join("; ")
                );
            }
            if grounded.is_empty() && !reported.is_empty() {
                (None, Vec::new())
            } else {
                let summary_ref = (!summary.is_empty()).then_some(summary.as_str());
                (
                    Some(AgentVerdict::Flagged),
                    build_agent_findings(&grounded, summary_ref),
                )
            }
        }
    };

    state.investigated.extend(investigated_extra);
    AgentAuditOutcome {
        verdict,
        findings,
        summary,
        investigated_files: state.investigated.into_iter().collect(),
        tool_calls: state.tool_calls_used,
        rounds: state.rounds,
        usage: state.spent,
        from_cache: false,
        trace_calls: state.trace_calls,
        termination_reason: state.termination_reason,
        findings_disproved: 0,
    }
}

pub(super) struct ParsedCall {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) raw_args: String,
}

pub(super) fn extract_tool_calls(message: &Value) -> Vec<ParsedCall> {
    message
        .get("tool_calls")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|call| ParsedCall {
                    id: call
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("call")
                        .to_string(),
                    name: call
                        .get("function")
                        .and_then(|f| f.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    raw_args: call
                        .get("function")
                        .and_then(|f| f.get("arguments"))
                        .and_then(Value::as_str)
                        .unwrap_or("{}")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}
