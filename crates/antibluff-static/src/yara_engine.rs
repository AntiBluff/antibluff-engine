//! Embedded and user-supplied YARA signature scanning engine.

mod comments;
mod guards;
mod parser;
#[cfg(test)]
mod tests;

pub use parser::parse_yara_source;

use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use anyhow::Result;
use comments::{comment_ranges, find_subslice};
use guards::{
    effective_confidence, extract_line_and_preview, is_benign_c2_preview,
    is_benign_registry_client_cred_hit, is_inert_reverse_shell_hit, is_persist_vocabulary_hit,
    should_skip_file, should_skip_rule,
};
use regex::bytes::Regex as BytesRegex;
use std::path::Path;

const EMBEDDED_YARA_SOURCE: &str = include_str!("../rules/supply_chain_threats.yar");

/// How many hits of one pattern are looked at to find one that is in code.
const MAX_HITS_PER_PATTERN: usize = 64;

pub fn embedded_yara_source() -> &'static str {
    EMBEDDED_YARA_SOURCE
}

#[derive(Debug, Clone)]
pub struct CompiledYaraRule {
    pub rule_name: String,
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: ThreatCategory,
    pub cwe_ids: Vec<String>,
    pub patterns: Vec<YaraPattern>,
    pub condition: YaraCondition,
}

#[derive(Debug, Clone)]
pub struct YaraPattern {
    pub identifier: String,
    pub matcher: PatternMatcher,
}

#[derive(Debug, Clone)]
pub enum PatternMatcher {
    Literal(Vec<u8>),
    LiteralNoCase(Vec<u8>),
    Regex(BytesRegex),
}

#[derive(Debug, Clone)]
pub enum YaraCondition {
    AnyOfThem,
    AllOfThem,
    AtLeast(usize),
}

#[derive(Debug, Clone)]
pub struct YaraEngine {
    rules: Vec<CompiledYaraRule>,
}

impl Default for YaraEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl YaraEngine {
    pub fn new() -> Self {
        let mut engine = Self { rules: Vec::new() };
        if let Ok(mut parsed) = parse_yara_source(EMBEDDED_YARA_SOURCE) {
            engine.rules.append(&mut parsed);
        }
        engine
    }

    pub fn load_additional_rules_file(&mut self, path: &Path) -> Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let parsed = parse_yara_source(&content)?;
        let count = parsed.len();
        self.rules.extend(parsed);
        Ok(count)
    }

    pub fn rules(&self) -> &[CompiledYaraRule] {
        &self.rules
    }

    pub fn scan_bytes(&self, relative_path: &str, data: &[u8]) -> Vec<Finding> {
        let mut findings = Vec::new();
        let lower_path = relative_path.to_ascii_lowercase();
        if should_skip_file(&lower_path) {
            return findings;
        }

        let lower_data: Option<Vec<u8>> = (data.len() <= 8 * 1024 * 1024)
            .then(|| data.iter().map(u8::to_ascii_lowercase).collect());

        // A comment is text the program does not run. Patterns are looked for in code only.
        let comments = comment_ranges(&lower_path, data);
        let in_comment = |offset: usize| {
            comments
                .iter()
                .any(|&(start, end)| offset >= start && offset < end)
        };

        for rule in &self.rules {
            if should_skip_rule(
                &rule.id,
                relative_path,
                &lower_path,
                data,
                lower_data.as_deref(),
            ) {
                continue;
            }

            // Per pattern: the first hit that is not inside a comment.
            let mut matched_patterns: Vec<(&str, usize, String)> = Vec::new();

            for pat in &rule.patterns {
                let mut from = 0;
                let mut hit_offset: Option<usize> = None;
                for _ in 0..MAX_HITS_PER_PATTERN {
                    let Some(at) = first_hit(&pat.matcher, data, lower_data.as_deref(), from)
                    else {
                        break;
                    };
                    let inert = rule.id == "YARA-REV-001"
                        && is_inert_reverse_shell_hit(&pat.identifier, data, at);
                    // Editor syntax-grammar vocabulary (`Register-ScheduledTask|Set-ScheduledTask|...`
                    // in an Ace/TextMate/Monarch highlighter table) colors code; it never runs it.
                    let vocabulary =
                        rule.id == "YARA-PERSIST-001" && is_persist_vocabulary_hit(data, at);
                    if !in_comment(at) && !inert && !vocabulary {
                        hit_offset = Some(at);
                        break;
                    }
                    from = at + 1;
                }

                if let Some(offset) = hit_offset {
                    let (line_no, preview) = extract_line_and_preview(data, offset);
                    if is_benign_c2_preview(&rule.id, &preview) {
                        continue;
                    }
                    matched_patterns.push((&pat.identifier, line_no, preview));
                }
            }

            let triggered = match rule.condition {
                YaraCondition::AnyOfThem => !matched_patterns.is_empty(),
                YaraCondition::AllOfThem => {
                    !rule.patterns.is_empty() && matched_patterns.len() == rule.patterns.len()
                }
                YaraCondition::AtLeast(n) => matched_patterns.len() >= n,
            };

            if triggered {
                if rule.id == "YARA-CRED-001"
                    && is_benign_registry_client_cred_hit(
                        &matched_patterns,
                        data,
                        lower_data.as_deref(),
                        &comments,
                    )
                {
                    continue;
                }
                let first_line = matched_patterns.first().map(|(_, l, _)| *l);
                let evidence = matched_patterns
                    .iter()
                    .take(4)
                    .map(|(id, line, prev)| format!("{} (line {}): {}", id, line, prev))
                    .collect::<Vec<_>>()
                    .join(" | ");

                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    description: format!(
                        "{} (YARA rule '{}')",
                        rule.description, rule.rule_name
                    ),
                    severity: rule.severity,
                    confidence: effective_confidence(rule, lower_data.as_deref()),
                    category: rule.category,
                    engine: DetectionEngine::YaraSignature,
                    file_path: Some(relative_path.to_string()),
                    file_kind: None,
                    start_line: first_line,
                    end_line: first_line,
                    evidence_snippet: Some(evidence),
                    cve_ids: vec![],
                    cwe_ids: rule.cwe_ids.clone(),
                    remediation: Some(
                        "Inspect the matched pattern in context and verify if this file performs unauthorized remote control or credential access."
                            .to_string(),
                    ),
                });
            }
        }

        findings
    }
}

/// The first hit of a pattern at or after `from`.
fn first_hit(
    matcher: &PatternMatcher,
    data: &[u8],
    lower_data: Option<&[u8]>,
    from: usize,
) -> Option<usize> {
    if from > data.len() {
        return None;
    }
    match matcher {
        PatternMatcher::Literal(needle) => find_subslice(&data[from..], needle).map(|at| at + from),
        PatternMatcher::LiteralNoCase(needle_lower) => lower_data
            .and_then(|low| find_subslice(&low[from..], needle_lower))
            .map(|at| at + from),
        PatternMatcher::Regex(re) => re.find_at(data, from).map(|m| m.start()),
    }
}
