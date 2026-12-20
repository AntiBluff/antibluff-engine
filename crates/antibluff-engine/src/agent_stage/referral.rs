//! Non-scoring Stage-4 referral signals for zero-finding packages:
//! 1. Capability-combination referral (reuses `jev_inputs::capabilities`, score >= 5).
//! 2. Purpose-vs-capability mismatch referral (pure-computation / parser / UI /
//!    validator packages carrying `execution`, `persistence`, or covert `network` combos).

use crate::jev_inputs::capabilities::{capabilities_of_lower, capability_score};
use antibluff_core::{Ecosystem, ExtractedArtifact, FileKind, Finding};
use antibluff_llm::build_project_context;
use std::fmt::Write;

/// Minimum capability-combination score to refer a zero-finding package to Stage 4.
/// Matches attack combinations such as `execution + decoding` (5), `execution + network` (5),
/// or `network + secrets/host_details` (5).
const CAPABILITY_COMBO_THRESHOLD: usize = 5;
/// Skip huge files when doing fast zero-finding capability referral.
const REFERRAL_FILE_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Cap how many capability pointers are rendered into the referral summary.
const MAX_REFERRAL_POINTERS: usize = 8;

const PURE_PURPOSE_KEYWORDS: &[&str] = &[
    "validat", "pars", "format", "lint", "svg", "csv", "xml", "yaml", "json", "markdown", "regex",
    "date", "time", "color", "css", "style", "theme", "icon", "ui", "react", "vue", "svelte",
    "chart", "math", "calc", "sort", "slug", "sanitize", "escape", "template", "schema", "dict",
    "font", "pretty",
];

const OPERATIONAL_PURPOSE_KEYWORDS: &[&str] = &[
    "cli", "shell", "exec", "spawn", "process", "proxy", "tunnel", "server", "client", "sdk",
    "http", "fetch", "network", "cloud", "deploy", "build", "bundler", "compiler", "plugin",
    "agent", "mcp", "browser", "scrape", "crawl", "download", "install", "ssh", "docker", "kube",
    "database", "redis", "mongo", "postgres", "sql", "auth", "oauth", "devtools", "debugger",
    "runner", "worker", "daemon", "service",
];

#[derive(Debug, Clone)]
pub(crate) struct CapabilityPointer {
    pub(crate) file_path: String,
    pub(crate) score: usize,
    pub(crate) capabilities: Vec<&'static str>,
    pub(crate) mismatch: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ReferralDecision {
    pub(crate) referred: bool,
    pub(crate) by_static_findings: bool,
    pub(crate) by_capability_or_mismatch: bool,
    pub(crate) pointers: Vec<CapabilityPointer>,
}

impl ReferralDecision {
    pub(crate) fn render_extra_context(&self) -> Option<String> {
        if self.pointers.is_empty() {
            return None;
        }
        let mut out = String::from(
            "=== CAPABILITY / PURPOSE-MISMATCH REFERRAL (non-scoring — verify intent) ===\n",
        );
        for ptr in self.pointers.iter().take(MAX_REFERRAL_POINTERS) {
            let kind = if ptr.mismatch {
                "purpose-vs-capability mismatch"
            } else {
                "high capability combination"
            };
            let _ = writeln!(
                out,
                "- {} ({kind}, score={}): capabilities=[{}]",
                ptr.file_path,
                ptr.score,
                ptr.capabilities.join(", ")
            );
        }
        Some(out)
    }
}

/// Evaluate whether a package should be referred to Stage 4 `agent` mode:
/// - Always referred when any non-CVE static finding exists.
/// - Otherwise (0 behavioral findings, unverified publisher), referred when any
///   non-vendored source file exhibits a multi-capability attack combination
///   (`capability_score >= 5`) or a purpose-vs-capability mismatch.
pub(crate) fn evaluate_agent_referral(
    ecosystem: Ecosystem,
    artifact: &ExtractedArtifact,
    trusted_summary: Option<&str>,
    findings: &[Finding],
) -> ReferralDecision {
    if super::verdict::agent_referral(findings) {
        return ReferralDecision {
            referred: true,
            by_static_findings: true,
            by_capability_or_mismatch: false,
            pointers: Vec::new(),
        };
    }
    if trusted_summary.is_some() {
        return ReferralDecision::default();
    }

    let ctx = build_project_context(
        ecosystem,
        artifact,
        trusted_summary,
        &[],
        &[],
        &Default::default(),
    );
    let declared = format!(
        "{} {}",
        artifact.resolved_name,
        ctx.declared_summary.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    let is_pure_purpose = is_pure_computation_purpose(&declared);

    let mut pointers = scan_capability_pointers(artifact, is_pure_purpose);
    pointers.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.mismatch.cmp(&a.mismatch))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });
    pointers.truncate(MAX_REFERRAL_POINTERS);

    let referred = !pointers.is_empty();
    ReferralDecision {
        referred,
        by_static_findings: false,
        by_capability_or_mismatch: referred,
        pointers,
    }
}

pub(super) fn is_pure_computation_purpose(name_and_desc_lower: &str) -> bool {
    let claims_pure = PURE_PURPOSE_KEYWORDS
        .iter()
        .any(|kw| name_and_desc_lower.contains(kw));
    let claims_operational = OPERATIONAL_PURPOSE_KEYWORDS
        .iter()
        .any(|kw| name_and_desc_lower.contains(kw));
    claims_pure && !claims_operational
}

fn is_candidate_source_file(path: &str, kind: FileKind, size_bytes: u64) -> bool {
    if size_bytes == 0 || size_bytes > REFERRAL_FILE_MAX_BYTES {
        return false;
    }
    if !matches!(
        kind,
        FileKind::JavaScript
            | FileKind::TypeScript
            | FileKind::Python
            | FileKind::Ruby
            | FileKind::Lua
            | FileKind::Shell
    ) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("node_modules/")
        || lower.ends_with(".d.ts")
        || lower.ends_with(".d.mts")
        || lower.ends_with(".map")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains(".test.")
        || lower.contains(".spec.")
    {
        return false;
    }
    true
}

fn scan_capability_pointers(
    artifact: &ExtractedArtifact,
    is_pure_purpose: bool,
) -> Vec<CapabilityPointer> {
    let mut pointers = Vec::new();
    for file in &artifact.files {
        if !is_candidate_source_file(&file.relative_path, file.kind, file.size_bytes) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&file.absolute_path) else {
            continue;
        };
        let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        let caps = capabilities_of_lower(&lower);
        if caps.is_empty() {
            continue;
        }
        let score = capability_score(&caps);
        let has = |c: &str| caps.contains(&c);
        let mismatch = is_pure_purpose
            && (has("execution")
                || has("persistence")
                || (has("network") && (has("secrets") || has("decoding") || has("host_details"))));
        if score >= CAPABILITY_COMBO_THRESHOLD || mismatch {
            pointers.push(CapabilityPointer {
                file_path: file.relative_path.clone(),
                score,
                capabilities: caps,
                mismatch,
            });
        }
    }
    pointers
}
