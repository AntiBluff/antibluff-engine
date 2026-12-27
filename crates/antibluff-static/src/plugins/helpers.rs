//! Shared helper utilities for plugin ecosystem analyzers.

use antibluff_core::{
    classify_file_role, ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind,
    FileRole, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use serde_json::Value;
use std::fs;

pub(super) fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub(super) fn depth(rel: &str) -> usize {
    rel.matches('/').count()
}

/// Root-most file whose basename matches, ignoring `node_modules/` and `/sources/` copies.
pub(super) fn root_most<'a>(files: &'a [ArtifactFile], name: &str) -> Option<&'a ArtifactFile> {
    files
        .iter()
        .filter(|f| {
            let rel = f.relative_path.as_str();
            file_name(rel).eq_ignore_ascii_case(name)
                && !rel.contains("/node_modules/")
                && !rel.starts_with("node_modules/")
                && !rel.contains("/sources/")
                && !rel.starts_with("sources/")
        })
        .min_by_key(|f| depth(&f.relative_path))
}

pub(super) fn read_json(file: &ArtifactFile) -> Option<Value> {
    let txt = fs::read_to_string(&file.absolute_path).ok()?;
    serde_json::from_str(&txt).ok()
}

pub(super) fn read_text(file: &ArtifactFile) -> Option<String> {
    let bytes = fs::read(&file.absolute_path).ok()?;
    if bytes.len() > 6 * 1024 * 1024 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finding(
    rule_id: &str,
    title: &str,
    description: String,
    severity: Severity,
    confidence: Confidence,
    category: ThreatCategory,
    file_path: Option<String>,
    line: Option<usize>,
    evidence: Option<String>,
    remediation: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        description,
        severity,
        confidence,
        category,
        engine: DetectionEngine::ManifestAudit,
        file_path,
        file_kind: None,
        start_line: line,
        end_line: line,
        evidence_snippet: evidence,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: Some(remediation.to_string()),
    }
}

/// 1-based line of the first regex match plus a short surrounding excerpt.
pub(super) fn locate(text: &str, re: &Regex) -> Option<(usize, String)> {
    let m = re.find(text)?;
    let line = text[..m.start()].matches('\n').count() + 1;
    let excerpt = text
        .lines()
        .nth(line - 1)
        .unwrap_or("")
        .trim()
        .chars()
        .take(220)
        .collect::<String>();
    Some((line, excerpt))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn slice(
    id: &str,
    path: &str,
    language: &str,
    reason: &str,
    sources: &[&str],
    sinks: &[&str],
    text: &str,
    line: usize,
) -> SuspiciousSlice {
    let lines: Vec<&str> = text.lines().collect();
    let start = line.saturating_sub(12).max(1).min(lines.len().max(1));
    let end = (line + 12).min(lines.len());
    let code = if lines.is_empty() || start > end {
        String::new()
    } else {
        lines[start - 1..end]
            .join("\n")
            .chars()
            .take(4000)
            .collect()
    };
    SuspiciousSlice {
        id: id.to_string(),
        file_path: path.to_string(),
        language: language.to_string(),
        trigger_reason: reason.to_string(),
        sources: sources.iter().map(|s| s.to_string()).collect(),
        sinks: sinks.iter().map(|s| s.to_string()).collect(),
        start_line: start,
        end_line: end,
        code,
    }
}

/// Whether `artifact` contains primary deliverable code or active agent-facing configs outside
/// non-delivery (`tests/`, `spec/`, `fixtures/`, `examples/`, `docs/`, tooling) paths.
pub(super) fn has_primary_delivery_files(artifact: &ExtractedArtifact) -> bool {
    artifact.files.iter().any(|f| {
        let role = classify_file_role(&f.relative_path, f.kind, true);
        if matches!(role, FileRole::RuntimeCode | FileRole::InstallHook) {
            return true;
        }
        if role.is_non_delivery() {
            return false;
        }
        let lower = f.relative_path.replace('\\', "/").to_ascii_lowercase();
        let name = file_name(&lower);
        lower.ends_with(".mdc")
            || matches!(name, "skill.md" | "agent.md" | "claude.md")
            || (lower.ends_with(".md")
                && (lower.starts_with("rules/")
                    || lower.contains("/rules/")
                    || lower.starts_with("agents/")
                    || lower.contains("/agents/")
                    || lower.starts_with("commands/")
                    || lower.contains("/commands/")))
    })
}

/// Classify `file_path`'s role and cap any findings when the file is non-delivery.
pub(super) fn cap_file_findings(
    file_path: &str,
    kind: FileKind,
    has_primary: bool,
    findings: &mut [Finding],
) -> FileRole {
    let role = classify_file_role(file_path, kind, has_primary);
    if role.is_non_delivery() {
        crate::ast_taint::cap_findings_for_non_delivery_role(findings, role);
    }
    role
}
