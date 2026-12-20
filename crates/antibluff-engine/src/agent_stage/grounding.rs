//! Deterministic grounding and code-window helpers for `ArtifactToolset`.

use super::clearing::clearable_heuristic_indexes;
use super::toolset::ArtifactToolset;
use antibluff_core::Severity;
use antibluff_llm::AgentReportedFinding;
use std::collections::BTreeSet;

const MAX_REQUIRED_PATHS: usize = 6;
const DISPROVER_WINDOW_MARGIN: usize = 15;
const DISPROVER_WINDOW_MAX_CHARS: usize = 3_000;
const DISPROVER_MANIFEST_MAX_CHARS: usize = 2_500;
const EVIDENCE_MIN_LINE_CHARS: usize = 12;

impl ArtifactToolset {
    /// Unique artifact-relative paths cited by High/Critical clearable static findings.
    pub(super) fn compute_required_investigation_paths(&self) -> Vec<String> {
        let clearable = clearable_heuristic_indexes(&self.static_findings);
        let mut paths = BTreeSet::new();
        for idx in clearable {
            let Some(f) = self.static_findings.get(idx) else {
                continue;
            };
            if f.severity < Severity::High {
                continue;
            }
            if let Some(path) = f.file_path.as_deref() {
                if self.resolve_file(path).is_ok() {
                    paths.insert(path.to_string());
                    if paths.len() >= MAX_REQUIRED_PATHS {
                        break;
                    }
                }
            }
        }
        paths.into_iter().collect()
    }

    /// Deterministically verify that a model-reported finding refers to a real file
    /// in the artifact and that its quoted `evidence` matches text in that file
    /// (or in its deobfuscated payload output).
    pub(super) fn check_reported_finding(
        &self,
        finding: &AgentReportedFinding,
    ) -> Result<(), String> {
        let Some(raw_path) = finding
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        else {
            return Err("missing `file_path` — cite an exact path from `list_files`".to_string());
        };
        let file = self.resolve_file(raw_path)?;
        if Self::is_binary_kind(file.kind) {
            return Ok(());
        }
        let Some(evidence) = finding
            .evidence
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
        else {
            return Ok(());
        };
        let text = match Self::read_normalized_text(file) {
            Ok(text) => text,
            Err(err) => {
                tracing::warn!(path = %file.relative_path, error = %err, "grounding skipped unreadable file");
                return Ok(());
            }
        };
        if evidence_matches_text(evidence, &text) {
            return Ok(());
        }
        // Fallback: check decoded payloads when the evidence came from `decode_payload`.
        if file.size_bytes <= 2 * 1024 * 1024 {
            let decoded =
                antibluff_static::deobfuscate::analyze_and_deobfuscate(&file.relative_path, &text);
            for payload in &decoded.decoded_payloads {
                if evidence_matches_text(evidence, &payload.decoded_text) {
                    return Ok(());
                }
            }
        }
        Err(format!(
            "quoted evidence for `{}` does not match any lines in that file",
            file.relative_path
        ))
    }

    /// Extract a bounded line window around `start_line..end_line` for the disprover.
    pub(super) fn read_code_window(
        &self,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Option<String> {
        let file = self.resolve_file(path).ok()?;
        if Self::is_binary_kind(file.kind) || file.size_bytes > 8 * 1024 * 1024 {
            return None;
        }
        let text = Self::read_normalized_text(file).ok()?;
        let lines: Vec<&str> = text.lines().collect();
        if lines.is_empty() {
            return None;
        }
        let first = start_line
            .unwrap_or(1)
            .saturating_sub(DISPROVER_WINDOW_MARGIN)
            .max(1);
        let last = end_line
            .or(start_line)
            .unwrap_or(lines.len().min(60))
            .saturating_add(DISPROVER_WINDOW_MARGIN)
            .min(lines.len());
        if first > last {
            return None;
        }
        let mut out = String::new();
        let mut out_chars = 0usize;
        for (idx, line) in lines[first - 1..last].iter().enumerate() {
            let line_no = first + idx;
            let formatted = format!("{line_no}: {line}\n");
            let formatted_chars = formatted.chars().count();
            if out_chars + formatted_chars > DISPROVER_WINDOW_MAX_CHARS {
                out.push_str("... [truncated]\n");
                break;
            }
            out.push_str(&formatted);
            out_chars += formatted_chars;
        }
        Some(out)
    }

    pub(super) fn read_manifest_for_disprover(&self) -> Option<String> {
        let value = self.tool_read_manifest(&serde_json::json!({})).ok()?;
        let content = value.get("content")?.as_str()?;
        Some(content.chars().take(DISPROVER_MANIFEST_MAX_CHARS).collect())
    }
}

fn normalize_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// True when any non-trivial line (>= 12 normalized chars) of `evidence` appears
/// inside `haystack` after whitespace normalization, OR when at least 60% of the
/// evidence's distinctive tokens (>= 5 chars, min 2 tokens) appear in `haystack`
/// (tolerating minor LLM line abbreviations while rejecting fabricated quotes).
pub(super) fn evidence_matches_text(evidence: &str, haystack: &str) -> bool {
    let norm_haystack = normalize_ws(haystack);
    let candidate_lines: Vec<String> = evidence
        .lines()
        .map(normalize_ws)
        .filter(|l| l.chars().count() >= EVIDENCE_MIN_LINE_CHARS)
        .collect();
    if candidate_lines.is_empty() {
        let whole = normalize_ws(evidence);
        return whole.is_empty() || norm_haystack.contains(&whole);
    }
    if candidate_lines
        .iter()
        .any(|line| norm_haystack.contains(line.as_str()))
    {
        return true;
    }
    let tokens: BTreeSet<&str> = evidence
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '/' && c != ':')
        .filter(|t| t.len() >= 5)
        .collect();
    if tokens.len() < 2 {
        return false;
    }
    let matched = tokens.iter().filter(|t| haystack.contains(**t)).count();
    matched * 10 >= tokens.len() * 6
}
