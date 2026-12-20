//! Request serialization, state payloads, and code-part splitting for Jev.

use super::catalog::{MAX_PARTS, PART_CHARS, PART_OVERLAP};
use super::resolve::ResolvedQuestion;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

/// Serializes as `{id: {type, instructions, criteria: {true, false}}, ...}` in question order.
pub struct QuestionSet<'a> {
    questions: &'a [ResolvedQuestion],
}

#[derive(Serialize)]
struct Noul<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    instructions: &'a str,
    criteria: Criteria<'a>,
}

#[derive(Serialize)]
struct Criteria<'a> {
    #[serde(rename = "true")]
    yes: &'a str,
    #[serde(rename = "false")]
    no: &'a str,
}

impl Serialize for QuestionSet<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.questions.len()))?;
        for q in self.questions {
            map.serialize_entry(
                q.id.as_str(),
                &Noul {
                    kind: "noul",
                    instructions: &q.instructions,
                    criteria: Criteria {
                        yes: &q.yes,
                        no: &q.no,
                    },
                },
            )?;
        }
        map.end()
    }
}

/// Package facts a reviewer would glance at. Left out on purpose: the file inventory and the
/// substring-inferred project type, which do not help judge one piece of code.
#[derive(Debug, Clone, Serialize)]
pub struct PackageState {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub how_it_runs: String,
    pub declared_summary: String,
    pub declared_author: String,
    pub declared_repository: String,
    pub verified_trusted_publisher: String,
}

impl PackageState {
    pub fn new(name: &str, version: &str, context: &crate::ProjectContext) -> Self {
        let declared = |value: &Option<String>| {
            value
                .as_deref()
                .filter(|v| !v.is_empty())
                .unwrap_or("(none declared)")
                .to_string()
        };
        Self {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: context.ecosystem.clone(),
            how_it_runs: context.runtime_trust_model.clone(),
            declared_summary: declared(&context.declared_summary),
            declared_author: declared(&context.declared_publisher_or_author),
            declared_repository: declared(&context.declared_repository_or_homepage),
            verified_trusted_publisher: context
                .verified_trusted_provider
                .as_deref()
                .filter(|v| !v.is_empty())
                .unwrap_or("no")
                .to_string(),
        }
    }
}

/// One thing Jev is asked about: a suspicious slice (with its sampled file put back whole) or,
/// in the second round, a code file that no slice showed.
#[derive(Debug, Clone)]
pub struct AuditUnit {
    pub id: String,
    pub file_path: String,
    pub language: String,
    pub start_line: usize,
    pub end_line: usize,
    pub trigger_reason: String,
    pub sources: Vec<String>,
    pub sinks: Vec<String>,
    pub code: String,
    /// Some of the file was never shown: it could not be put back whole.
    pub code_truncated: bool,
    /// A HIGH or CRITICAL static finding is linked to this code.
    pub strong_static_linked: bool,
    /// A second-round file rather than a slice.
    pub swept: bool,
}

#[derive(Serialize)]
pub struct SliceState<'a> {
    pub package: &'a PackageState,
    pub file: &'a str,
    pub language: &'a str,
    pub lines: String,
    pub why_static_analysis_flagged_it: &'a str,
    pub data_sources_seen: &'a [String],
    pub sensitive_calls_seen: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_is_one_part_of_the_file: Option<String>,
    pub code: &'a str,
}

#[derive(Serialize)]
pub struct JevRequest<'a> {
    pub model: &'a str,
    pub state: SliceState<'a>,
    pub questions: QuestionSet<'a>,
}

/// The request for part `part` of `unit`, whose code was split into `parts`, asking
/// the `questions` (the calibrated set, or the caller's overrides — see
/// [`super::resolve_questions`]).
pub fn build_request<'a>(
    model: &'a str,
    package: &'a PackageState,
    unit: &'a AuditUnit,
    parts: &'a [String],
    part: usize,
    questions: &'a [ResolvedQuestion],
) -> JevRequest<'a> {
    JevRequest {
        model,
        state: SliceState {
            package,
            file: &unit.file_path,
            language: &unit.language,
            lines: format!("{}-{}", unit.start_line, unit.end_line),
            why_static_analysis_flagged_it: &unit.trigger_reason,
            data_sources_seen: &unit.sources,
            sensitive_calls_seen: &unit.sinks,
            code_is_one_part_of_the_file: (parts.len() > 1).then(|| {
                format!(
                    "part {} of {}; the other parts are judged separately",
                    part + 1,
                    parts.len()
                )
            }),
            code: &parts[part],
        },
        questions: QuestionSet { questions },
    }
}

/// Split long code into parts of at most `PART_CHARS` characters, cutting at a line end where
/// one exists in the second half of the window (minified one-line files are cut mid-line).
pub fn code_parts(code: &str) -> Vec<String> {
    let chars: Vec<char> = code.chars().collect();
    if chars.len() <= PART_CHARS {
        return vec![code.to_string()];
    }
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < chars.len() {
        let mut end = (pos + PART_CHARS).min(chars.len());
        if end < chars.len() {
            if let Some(newline) = (pos + PART_CHARS / 2..end)
                .rev()
                .find(|&i| chars[i] == '\n')
            {
                end = newline + 1;
            }
        }
        parts.push(chars[pos..end].iter().collect());
        if end >= chars.len() {
            break;
        }
        pos = (end - PART_OVERLAP).max(pos + 1);
    }
    parts
}

/// Indexes of the parts that are sent: all of them, or the first and last halves of
/// `MAX_PARTS` when there are more.
pub fn parts_to_send(total: usize) -> Vec<usize> {
    if total <= MAX_PARTS {
        return (0..total).collect();
    }
    let half = MAX_PARTS / 2;
    (0..half).chain(total - half..total).collect()
}
