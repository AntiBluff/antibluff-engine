//! Benign-clear eligibility rules and finding-lowering logic for the agentic auditor.

use super::ioc_tools::AGENT_TEXT_SCAN_MAX_BYTES;
use super::toolset::ArtifactToolset;
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};

/// Appended to a heuristic finding the agentic auditor cleared. The finding stays in
/// the report at Low confidence; it no longer counts as evidence.
pub(crate) const AGENT_CLEARED_MARK: &str = " [agent: the agentic auditor investigated this package with its tools and returned a benign verdict; the finding stays in the report but no longer counts as evidence]";

/// Shape findings a benign agent verdict may never clear. The hollow/stub family,
/// identity-mismatch family, unreferenced phantom-dependency family, out-of-registry
/// URL/git dependency family, and opaque entrypoint family describe what the package
/// *is* — not behaviour: reading the package's own code cannot disprove them.
const NON_CLEARABLE_SHAPE_RULES: &[&str] = &[
    "BIN-MASQUERADE-EXT-001",
    "MANIFEST-HOLLOW-PKG-001",
    "MANIFEST-IDENTITY-MISMATCH-001",
    "MANIFEST-NPM-PHANTOM-DEP-001",
    "MANIFEST-NPM-URLDEP-001",
    "MANIFEST-OPAQUE-ENTRYPOINT-001",
];

/// Binary size threshold above which agent inspection tools cannot scan a file in full:
/// a `Cleared` verdict must never lower a `High`/`Critical` finding on such a file.
const UNREADABLE_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// True when `engine` is one of the static heuristic/structural/binary engines whose
/// findings can corroborate an uncertain verdict or be cleared by a benign agent audit.
pub(super) fn is_heuristic_engine(engine: DetectionEngine) -> bool {
    matches!(
        engine,
        DetectionEngine::YaraSignature
            | DetectionEngine::Deobfuscator
            | DetectionEngine::AstTaint
            | DetectionEngine::ManifestAudit
            | DetectionEngine::GoblinBinary
            | DetectionEngine::GhidraDecompiler
    )
}

/// Which static findings a benign verdict may lower: heuristic engines plus provenance
/// context — never hard invariants, never advisories or CVE/zero-day facts, never
/// the non-clearable shape family above, and never `High`/`Critical` findings on
/// files too large for the agent's tools to inspect.
pub(super) fn clearable_heuristic_indexes_for_artifact(
    findings: &[Finding],
    artifact: Option<&ExtractedArtifact>,
) -> Vec<usize> {
    findings
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            let heuristic_engine = is_heuristic_engine(f.engine);
            let provenance = f.rule_id.starts_with("PROVENANCE-");
            let is_fact = matches!(
                f.category,
                ThreatCategory::KnownCve
                    | ThreatCategory::MaliciousAdvisory
                    | ThreatCategory::ZeroDayVulnerability
            );
            let is_shape = NON_CLEARABLE_SHAPE_RULES.contains(&f.rule_id.as_str());
            let unreadable_large = is_unreadable_large_finding(f, artifact);
            (heuristic_engine || provenance)
                && !is_fact
                && !is_shape
                && !unreadable_large
                && !antibluff_core::is_hard_invariant(f)
        })
        .map(|(index, _)| index)
        .collect()
}

pub(super) fn clearable_heuristic_indexes(findings: &[Finding]) -> Vec<usize> {
    clearable_heuristic_indexes_for_artifact(findings, None)
}

fn is_unreadable_large_finding(f: &Finding, artifact: Option<&ExtractedArtifact>) -> bool {
    if f.severity < Severity::High {
        return false;
    }
    let (Some(art), Some(path)) = (artifact, f.file_path.as_deref()) else {
        return false;
    };
    art.files.iter().any(|af| {
        af.relative_path == path && {
            let limit = if ArtifactToolset::is_binary_kind(af.kind) {
                UNREADABLE_BINARY_BYTES
            } else {
                AGENT_TEXT_SCAN_MAX_BYTES
            };
            af.size_bytes > limit
        }
    })
}

/// Lower the findings a benign verdict cleared (never delete), then re-grade the
/// provenance contexts whose behavioural backing was just removed.
pub(crate) fn apply_agent_clear(findings: &mut [Finding], indexes: &[usize]) -> usize {
    let mut lowered = 0;
    for &index in indexes {
        if let Some(finding) = findings.get_mut(index) {
            if finding.confidence != Confidence::Low {
                lowered += 1;
            }
            finding.confidence = Confidence::Low;
            if !finding.description.contains(AGENT_CLEARED_MARK) {
                finding.description.push_str(AGENT_CLEARED_MARK);
            }
        }
    }
    antibluff_static::provenance::recheck_behavioural_corroboration(findings);
    lowered
}
