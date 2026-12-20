//! Project context construction and prompt rendering for Stage-4 auditors.

use super::manifest::extract_manifest_fields;
use super::reputation::registry_reputation_note;
use super::vendor::vendor_binding_note;
use antibluff_core::{Ecosystem, ExtractedArtifact, FileKind, Finding, SuspiciousSlice};
use serde::Serialize;

/// The package facts both auditors are given: declared purpose, inferred project type,
/// expected work, file composition, and the anomalies observed before the audit.
///
/// The three prose fields are resolved texts: the calibrated default, or the
/// caller's override (see [`crate::prompts`]).
#[derive(Debug, Clone, Serialize)]
pub struct ProjectContext {
    pub ecosystem: String,
    pub runtime_trust_model: String,
    pub verified_trusted_provider: Option<String>,
    pub declared_publisher_or_author: Option<String>,
    pub declared_repository_or_homepage: Option<String>,
    pub declared_summary: Option<String>,
    pub inferred_project_type: String,
    pub expected_work: String,
    pub total_files: usize,
    pub js_ts_files: usize,
    pub python_files: usize,
    pub native_binaries: usize,
    /// `[rule id] title: description` of the first findings made before the audit.
    pub observations: Vec<String>,
}

impl ProjectContext {
    /// The block appended to the generative auditor's user prompt, rendered from
    /// `template` — `None` keeps the built-in default wrapper.
    pub fn to_prompt_text(&self, template: Option<&str>) -> String {
        use crate::prompts::{render_template, DEFAULT_CONTEXT_BLOCK_TEMPLATE};

        let none = "(none declared)";
        let total_files = self.total_files.to_string();
        let js_ts_files = self.js_ts_files.to_string();
        let python_files = self.python_files.to_string();
        let native_binaries = self.native_binaries.to_string();
        let anomaly_count = self.observations.len().to_string();
        let anomalies = if self.observations.is_empty() {
            "None flagged prior to LLM audit".to_string()
        } else {
            self.observations.join("\n  ")
        };
        render_template(
            template.unwrap_or(DEFAULT_CONTEXT_BLOCK_TEMPLATE),
            &[
                ("ecosystem", self.ecosystem.as_str()),
                ("runtime_trust_model", self.runtime_trust_model.as_str()),
                (
                    "verified_trusted_provider",
                    self.verified_trusted_provider
                        .as_deref()
                        .unwrap_or("NO (unverified publisher)"),
                ),
                (
                    "declared_publisher_or_author",
                    self.declared_publisher_or_author.as_deref().unwrap_or(none),
                ),
                (
                    "declared_repository_or_homepage",
                    self.declared_repository_or_homepage
                        .as_deref()
                        .unwrap_or(none),
                ),
                (
                    "declared_summary",
                    self.declared_summary.as_deref().unwrap_or(none),
                ),
                ("inferred_project_type", self.inferred_project_type.as_str()),
                ("expected_work", self.expected_work.as_str()),
                ("total_files", total_files.as_str()),
                ("js_ts_files", js_ts_files.as_str()),
                ("python_files", python_files.as_str()),
                ("native_binaries", native_binaries.as_str()),
                ("anomaly_count", anomaly_count.as_str()),
                ("anomalies", anomalies.as_str()),
            ],
        )
    }
}

/// Gather the package facts for an audit from its manifest, file list, prior findings, and
/// the slices the audit will read (used only for the vendor-endpoint binding fact).
///
/// `context` resolves the prose fields (the runtime trust model and the inferred
/// project type's label / expected work): the calibrated defaults, or the
/// caller's overrides (see [`crate::prompts`]).
pub fn build_project_context(
    ecosystem: Ecosystem,
    artifact: &ExtractedArtifact,
    trusted_provider_summary: Option<&str>,
    prior_findings: &[Finding],
    slices: &[SuspiciousSlice],
    context: &crate::prompts::ContextTextOverrides,
) -> ProjectContext {
    let (description, publisher_or_author, repository_url) =
        extract_manifest_fields(ecosystem, artifact);

    let name_and_desc = format!("{} {}", artifact.resolved_name, description).to_ascii_lowercase();
    let project_type_key = infer_project_type_key(&name_and_desc);
    let (project_type, expected_work) = context.project_type(project_type_key);

    let js_ts_count = artifact
        .files
        .iter()
        .filter(|f| matches!(f.kind, FileKind::JavaScript | FileKind::TypeScript))
        .count();
    let py_count = artifact
        .files
        .iter()
        .filter(|f| f.kind == FileKind::Python)
        .count();
    let native_count = artifact
        .files
        .iter()
        .filter(|f| {
            matches!(
                f.kind,
                FileKind::NativeElf | FileKind::NativeMachO | FileKind::NativePe
            )
        })
        .count();

    let observations: Vec<String> = prior_findings
        .iter()
        .take(8)
        .map(|f| format!("[{}] {}: {}", f.rule_id, f.title, f.description))
        .collect();

    let non_empty = |value: String| (!value.is_empty()).then_some(value);
    let registry_note = registry_reputation_note(artifact);
    let vendor_note = vendor_binding_note(&repository_url, slices);
    let declared_summary = join_summary_parts(non_empty(description), registry_note, vendor_note);

    ProjectContext {
        ecosystem: ecosystem.to_string(),
        runtime_trust_model: context.trust_model(ecosystem),
        verified_trusted_provider: trusted_provider_summary.map(str::to_string),
        declared_publisher_or_author: non_empty(publisher_or_author),
        declared_repository_or_homepage: non_empty(repository_url),
        declared_summary,
        inferred_project_type: project_type,
        expected_work,
        total_files: artifact.files.len(),
        js_ts_files: js_ts_count,
        python_files: py_count,
        native_binaries: native_count,
        observations,
    }
}

fn infer_project_type_key(name_and_desc: &str) -> &'static str {
    if ["react", "tailwind", "ui", "css", "theme", "icon", "chart"]
        .iter()
        .any(|kw| name_and_desc.contains(kw))
    {
        "frontend"
    } else if ["crypt", "hash", "jwt", "encode"]
        .iter()
        .any(|kw| name_and_desc.contains(kw))
    {
        "crypto"
    } else if ["kube", "cloud", "sdk", "client", "api"]
        .iter()
        .any(|kw| name_and_desc.contains(kw))
    {
        "api_sdk"
    } else {
        "general"
    }
}

fn join_summary_parts(
    desc: Option<String>,
    reg: Option<String>,
    vendor: Option<String>,
) -> Option<String> {
    let parts: Vec<String> = [desc, reg, vendor].into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}
