//! Findings, suspicious slices, binary summaries, and the risk verdict.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

use super::*;

const FINGERPRINT_VERSION: &[u8] = b"v1\0";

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

impl Finding {
    /// Deterministic, line-number-independent fingerprint for CI baseline diffing.
    ///
    /// Hashes `rule_id`, normalized relative `file_path`, and whitespace-normalized
    /// `evidence_snippet` (falling back to `title` when no snippet is present).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        compute_finding_fingerprint(
            &self.rule_id,
            self.file_path.as_deref(),
            self.evidence_snippet.as_deref(),
            &self.title,
        )
    }
}

/// Normalize a finding's relative file path for cross-platform fingerprinting.
#[must_use]
pub fn normalize_finding_path(file_path: Option<&str>) -> String {
    let Some(raw) = file_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let normalized = raw.replace('\\', "/");
    let mut trimmed = normalized.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.to_string()
}

/// Strip leading `  123 |` line-number gutters emitted by static/AST code snippets
/// so shifting line numbers does not invalidate baseline fingerprints.
fn strip_numbered_line_prefix(line: &str) -> &str {
    let trimmed = line.trim_start();
    let digit_end = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digit_end == 0 {
        return line;
    }
    let after_digits = trimmed[digit_end..].trim_start();
    after_digits.strip_prefix('|').unwrap_or(line)
}

/// Normalize evidence snippet or fallback title by stripping line-number gutters
/// and collapsing whitespace runs.
#[must_use]
pub fn normalize_evidence_context(snippet: Option<&str>, fallback_title: &str) -> String {
    let source = snippet
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_title);
    source
        .lines()
        .map(strip_numbered_line_prefix)
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Compute a deterministic 32-hex-character SHA-256 baseline fingerprint for a finding.
#[must_use]
pub fn compute_finding_fingerprint(
    rule_id: &str,
    file_path: Option<&str>,
    evidence_snippet: Option<&str>,
    fallback_title: &str,
) -> String {
    let norm_path = normalize_finding_path(file_path);
    let norm_context = normalize_evidence_context(evidence_snippet, fallback_title);

    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_VERSION);
    hasher.update(rule_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_context.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..32].to_string()
}

/// Record of a finding matched and suppressed by a CI baseline (`--baseline`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedFinding {
    pub fingerprint: String,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub title: String,
    pub reason: String,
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
