//! Deterministic pre-finish verification gates and `finish` tool schema contract.

use super::types::{AgentReportedFinding, AgentToolset};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// OpenAI function-calling schema for the loop-owned `finish` tool.
pub(crate) fn finish_tool_definition() -> Value {
    json!({
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Conclude the audit and submit your final structured verdict. Call this exactly once after investigating the package.",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "string",
                        "enum": ["malicious", "benign", "uncertain"],
                        "description": "Final package verdict."
                    },
                    "summary": {
                        "type": "string",
                        "description": "Concise summary of what you examined and concluded."
                    },
                    "investigated_files": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Artifact-relative file paths you examined."
                    },
                    "findings": {
                        "type": "array",
                        "description": "Confirmed malicious findings (empty for benign).",
                        "items": {
                            "type": "object",
                            "properties": {
                                "classification": {
                                    "type": "string",
                                    "enum": [
                                        "reverse_shell",
                                        "credential_exfiltration",
                                        "remote_control_c2",
                                        "backdoor_obfuscation",
                                        "persistence"
                                    ]
                                },
                                "title": { "type": "string" },
                                "description": { "type": "string" },
                                "file_path": { "type": "string" },
                                "start_line": { "type": "integer" },
                                "end_line": { "type": "integer" },
                                "severity": {
                                    "type": "string",
                                    "enum": ["low", "medium", "high", "critical"]
                                },
                                "confidence": {
                                    "type": "string",
                                    "enum": ["low", "medium", "high"]
                                },
                                "evidence": {
                                    "type": "string",
                                    "description": "Exact code lines from the file that prove the malicious behaviour."
                                }
                            },
                            "required": ["classification", "description", "file_path", "evidence"]
                        }
                    }
                },
                "required": ["verdict", "summary", "investigated_files", "findings"],
                "additionalProperties": false
            }
        }
    })
}

/// Ensure the `finish` tool schema is present in the advertised `tools` array.
pub(crate) fn ensure_finish_tool(mut tools: Value) -> Value {
    if let Some(arr) = tools.as_array_mut() {
        let has_finish = arr.iter().any(|t| {
            t.get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                == Some("finish")
        });
        if !has_finish {
            arr.push(finish_tool_definition());
        }
    }
    tools
}

/// Verify that every required file path was actually investigated before accepting
/// a `Cleared` verdict.
pub(crate) fn check_cleared_coverage(
    toolset: &dyn AgentToolset,
    investigated: &BTreeSet<String>,
    tool_calls_used: usize,
) -> Result<(), String> {
    let required = toolset.required_investigation_paths();
    if required.is_empty() {
        return Ok(());
    }
    let missing: Vec<&str> = required
        .iter()
        .map(String::as_str)
        .filter(|path| !investigated.contains(*path))
        .collect();
    if missing.is_empty() && tool_calls_used > 0 {
        return Ok(());
    }
    if missing.is_empty() {
        return Err(
            "Cannot clear a referred package with zero tool calls; inspect the flagged files first."
                .to_string(),
        );
    }
    Err(format!(
        "Cannot clear this package yet: you have not inspected the following flagged file(s): {}. \
         Read or triage them before calling `finish`.",
        missing.join(", ")
    ))
}

/// Deterministically verify each reported finding against the artifact.
/// Returns `(grounded_findings, rejection_reasons)`.
pub(crate) fn validate_flagged_findings(
    toolset: &dyn AgentToolset,
    reported: &[AgentReportedFinding],
) -> (Vec<AgentReportedFinding>, Vec<String>) {
    let mut grounded = Vec::with_capacity(reported.len());
    let mut errors = Vec::new();
    for (idx, finding) in reported.iter().enumerate() {
        match toolset.verify_reported_finding(finding) {
            Ok(()) => grounded.push(finding.clone()),
            Err(reason) => errors.push(format!("finding[{idx}]: {reason}")),
        }
    }
    (grounded, errors)
}
