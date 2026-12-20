//! Referral context rendering for the agentic auditor.

use super::ioc_tools::is_platform_companion_name;
use antibluff_core::{ExtractedArtifact, FileKind, Finding, SuspiciousSlice, ThreatCategory};
use antibluff_llm::{rank_slices_for_audit, AgentSkills};
use std::collections::BTreeMap;
use std::fmt::Write;

const MAX_REFERRED_FINDINGS: usize = 40;
const MAX_ATTENTION_SLICES: usize = 12;
const MAX_LISTED_BINARIES: usize = 8;
const MAX_LISTED_MANIFESTS: usize = 6;
const MAX_LISTED_COMPANIONS: usize = 6;

/// Render the referral summary the agentic auditor starts from: the static findings
/// table, pointers to the highest-ranked slices, an inventory digest, and — when the
/// scan carries detection skills — the advisory catalog section. Everything it needs
/// to plan an investigation — never the full file contents.
pub(crate) fn render_referral_summary(
    artifact: &ExtractedArtifact,
    findings: &[Finding],
    slices: &[SuspiciousSlice],
    skills: &AgentSkills,
) -> String {
    let mut behavioral: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.category != ThreatCategory::KnownCve)
        .collect();
    behavioral.sort_by_key(|a| std::cmp::Reverse(a.severity));

    let mut out = String::new();
    render_findings_section(&mut out, &behavioral);
    render_pointers_section(&mut out, slices, findings);
    render_inventory_section(&mut out, artifact, &behavioral);

    // The operator's detection skills, when the scan carries any: one line per
    // skill under the advisory frame, bodies loaded on demand.
    if let Some(section) = skills.catalog_section() {
        let _ = write!(out, "\n{section}");
    }
    out
}

fn render_findings_section(out: &mut String, behavioral: &[&Finding]) {
    out.push_str("=== WHY THIS PACKAGE WAS REFERRED ===\n");
    if behavioral.is_empty() {
        out.push_str("(no static findings — defensive review)");
        return;
    }
    for (index, finding) in behavioral.iter().enumerate().take(MAX_REFERRED_FINDINGS) {
        let _ = writeln!(
            out,
            "{}. [{}/{}] {} — {} — {}",
            index + 1,
            finding.severity,
            finding.confidence,
            finding.rule_id,
            finding.file_path.as_deref().unwrap_or("(package-level)"),
            finding.title
        );
    }
    if behavioral.len() > MAX_REFERRED_FINDINGS {
        let _ = writeln!(
            out,
            "(+ {} more findings; examine the report data in the artifact)",
            behavioral.len() - MAX_REFERRED_FINDINGS
        );
    }
}

fn render_pointers_section(out: &mut String, slices: &[SuspiciousSlice], findings: &[Finding]) {
    out.push_str("\n=== STATIC ATTENTION POINTERS (start here, then verify) ===\n");
    let ranked = rank_slices_for_audit(slices, findings, MAX_ATTENTION_SLICES);
    if ranked.is_empty() {
        out.push_str("(static analysis produced no code slices)");
        return;
    }
    for slice in ranked {
        let _ = writeln!(
            out,
            "- {} lines {}-{}: {}",
            slice.file_path, slice.start_line, slice.end_line, slice.trigger_reason
        );
    }
}

fn render_inventory_section(
    out: &mut String,
    artifact: &ExtractedArtifact,
    behavioral: &[&Finding],
) {
    out.push_str("\n=== FILE INVENTORY DIGEST ===\n");
    let _ = writeln!(out, "{} files total.", artifact.files.len());
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for file in &artifact.files {
        *kinds.entry(format!("{:?}", file.kind)).or_default() += 1;
    }
    for (kind, count) in &kinds {
        let _ = writeln!(out, "- {kind}: {count}");
    }
    let binaries: Vec<&str> = artifact
        .files
        .iter()
        .filter(|f| {
            matches!(
                f.kind,
                FileKind::NativeMachO | FileKind::NativeElf | FileKind::NativePe
            )
        })
        .map(|f| f.relative_path.as_str())
        .take(MAX_LISTED_BINARIES)
        .collect();
    if !binaries.is_empty() {
        let _ = writeln!(out, "Native binaries: {}", binaries.join(", "));
    }
    let manifests: Vec<&str> = artifact
        .files
        .iter()
        .filter(|f| f.kind == FileKind::ManifestJson)
        .map(|f| f.relative_path.as_str())
        .take(MAX_LISTED_MANIFESTS)
        .collect();
    if !manifests.is_empty() {
        let _ = writeln!(out, "Manifests: {}", manifests.join(", "));
    }
    let platform_companions: Vec<&str> = artifact
        .dependencies
        .iter()
        .map(|d| d.name.as_str())
        .filter(|name| is_platform_companion_name(name))
        .take(MAX_LISTED_COMPANIONS)
        .collect();
    if !platform_companions.is_empty()
        && behavioral
            .iter()
            .any(|f| f.rule_id.starts_with("AST-TAINT-RCE"))
    {
        let _ = writeln!(
            out,
            "Companion binary delegation: spawns/depends on platform-specific companion package(s) ({}); inspect with `inspect_dependencies` and verify whether the publisher is verified before clearing.",
            platform_companions.join(", ")
        );
    }
}
