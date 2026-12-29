//! Findings, suspicious slices, binary summaries, and the risk verdict.

use serde::{Deserialize, Serialize};
use std::fmt;

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: ThreatCategory,
    pub engine: DetectionEngine,
    pub file_path: Option<String>,
    /// File kind determined by magic-byte signature / classification when the finding was emitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_kind: Option<FileKind>,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub evidence_snippet: Option<String>,
    pub cve_ids: Vec<String>,
    pub cwe_ids: Vec<String>,
    pub remediation: Option<String>,
}

/// High-signal code or decompiled pseudo-C slice isolated in Stage 2 or Stage 3
/// for Stage 4 LLM semantic zero-day & behavioral verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousSlice {
    pub id: String,
    pub file_path: String,
    pub language: String,
    pub trigger_reason: String,
    pub sources: Vec<String>,
    pub sinks: Vec<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhidraDecompiledFunction {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub matched_sinks: Vec<String>,
    pub callers: Vec<String>,
    pub callees: Vec<String>,
    pub decompiled_c: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryAnalysisSummary {
    pub relative_path: String,
    pub format: String,
    pub architectures: Vec<String>,
    pub is_stripped: bool,
    pub has_rwx_segments: bool,
    pub max_section_entropy: f64,
    pub suspicious_imports: Vec<String>,
    pub suspicious_strings: Vec<String>,
    pub ghidra_analyzed: bool,
    pub ghidra_functions_total: usize,
    pub ghidra_sink_functions: Vec<GhidraDecompiledFunction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskVerdict {
    Clean,
    LowRisk,
    Suspicious,
    MaliciousOrCritical,
}

impl RiskVerdict {
    /// Returns `true` when this verdict is at least as severe as `threshold`.
    pub fn meets_threshold(self, threshold: RiskVerdict) -> bool {
        self >= threshold
    }
}

impl fmt::Display for RiskVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RiskVerdict::Clean => write!(f, "CLEAN"),
            RiskVerdict::LowRisk => write!(f, "LOW_RISK"),
            RiskVerdict::Suspicious => write!(f, "SUSPICIOUS"),
            RiskVerdict::MaliciousOrCritical => write!(f, "MALICIOUS_OR_CRITICAL"),
        }
    }
}
