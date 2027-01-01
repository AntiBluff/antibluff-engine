//! Layer 1 hard-compromise gate and Layer 2 operational de-escalation.

mod operational;

use super::verify::extract_http_urls;
use super::{verify_artifact_provenance, VerifiedProviderMatch};
use crate::StaticScanOutput;
use antibluff_core::{
    evidence_class, Confidence, EvidenceClass, ExtractedArtifact, FileKind, Finding, Severity,
};
use std::fs;

const TRUSTED_PROVIDER_DEESCALATION_MARKER: &str = "[trusted-provider: de-escalated";

/// Record of a finding lowered by trusted-provider Layer 2 so later stages
/// (Stage 3 native binary analysis or Stage 3b registry provenance) can
/// retroactively restore its original confidence if a Layer-1 hard compromise
/// invariant fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProviderDeescalation {
    pub finding_index: usize,
    pub original_confidence: Confidence,
}

/// Summary of post-Stage-3 trusted-provider Layer-1/Layer-2 reconciliation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PostBinaryTrustedProviderOutcome {
    pub binary_deescalated: usize,
    pub stage2_restored: usize,
}

/// Summary of post-Stage-3b trusted-provider provenance takeover reconciliation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PostProvenanceTrustedProviderOutcome {
    pub provenance_takeover: bool,
    pub findings_restored: usize,
    pub provenance_upgraded: usize,
}

/// Perform Two-Layer In-Depth Verification when an artifact belongs to a Verified Trusted Provider:
/// - Layer 1 (Hard Compromise Invariant Gate): Never relaxes any package with obfuscation (`DEOBF-*`),
///   phantom dependencies, `.pth` persistence, YARA hits, High/Critical binary/Ghidra findings
///   (`BIN-*`/`GHIDRA-*`), unattested registry provenance takeover signals, credential exfiltration,
///   high-risk shell commands (`curl`, `wget`, `npm install -g`, `eval`), wiper prompts, or
///   C2/webhook/IP URLs.
/// - Layer 2 (Operational Verification): Clears legitimate build/symlink/funding hooks, first-party
///   binary downloaders that only contact the provider's verified domains and touch zero credentials,
///   and Low/Medium capability-only binary/Ghidra triage signals.
pub fn verify_trusted_provider_findings(
    artifact: &ExtractedArtifact,
    combined: &mut StaticScanOutput,
) -> Option<VerifiedProviderMatch> {
    let verified = verify_artifact_provenance(artifact)?;

    // Layer 1: Universal Hard Compromise Invariant Gate
    if has_hard_compromise_invariant(artifact, combined) {
        return Some(verified);
    }

    combined
        .suspicious_slices
        .retain(|s| !s.id.starts_with("manifest-identity-sign-"));

    // Layer 2: De-escalate (never delete) install-time / operational findings for a verified
    // provider. Suspicious slices are preserved so the Stage 4 semantic auditor still runs.
    let hooks_verified_safe = operational::verify_all_lifecycle_hook_scripts(artifact, &verified);
    for (idx, f) in combined.findings.iter_mut().enumerate() {
        let rid = f.rule_id.as_str();
        let is_operational_ast = matches!(
            rid,
            "AST-INSTALL-EXEC-001"
                | "AST-TAINT-RCE-001"
                | "AST-TOPLEVEL-EXEC-001"
                | "AST-DYNAMIC-IMPORT-001"
        ) || (rid == "AST-PARAM-EXFIL-001"
            && f.severity <= Severity::Medium);

        let should_downgrade = if is_operational_ast {
            f.file_path.as_deref().is_some_and(|fpath| {
                operational::is_script_file_operationally_safe(fpath, artifact, &verified)
            })
        } else if (verified.ecosystem == "browser_extension"
            && matches!(
                rid,
                "MANIFEST-EXT-DEBUGGER-001"
                    | "MANIFEST-EXT-COOKIES-001"
                    | "MANIFEST-EXT-ALLURLS-001"
                    | "MANIFEST-EXT-NATIVE-001"
            ))
            || (rid == "MANIFEST-NPM-HOOK-001" && hooks_verified_safe)
        {
            true
        } else {
            is_low_or_medium_binary_capability(f) && f.confidence > Confidence::Low
        };

        if should_downgrade {
            if let Some(original_confidence) = downgrade_for_trusted_provider(f) {
                combined
                    .trusted_provider_deescalations
                    .push(TrustedProviderDeescalation {
                        finding_index: idx,
                        original_confidence,
                    });
            }
        }
    }

    Some(verified)
}

/// Layer 2 (Post-Binary): De-escalate Low/Medium capability-only `BIN-*` and `GHIDRA-*`
/// findings on a Verified Trusted Provider when Layer 1 finds no hard compromise invariant across
/// the combined Stage-2 and Stage-3 findings.
///
/// High/Critical binary and Ghidra findings trip Layer 1 and are never lowered; all binary and
/// Ghidra forensic slices remain intact for Stage-4 semantic auditing.
pub fn deescalate_trusted_provider_binary_findings(
    artifact: &ExtractedArtifact,
    findings: &mut [Finding],
) -> usize {
    let mut unused = Vec::new();
    reconcile_trusted_provider_post_binary(artifact, findings, &mut unused).binary_deescalated
}

/// Reconcile Stage-2 trusted-provider Layer-2 de-escalations once Stage 3 has appended native
/// binary and Ghidra findings.
///
/// If Stage 3 introduces a Layer-1 hard compromise invariant (`High`/`Critical` `BIN-*` or
/// `GHIDRA-*` at `>= Medium` confidence), all recorded Stage-2 operational findings are restored
/// to their original confidence. Otherwise, Low/Medium capability-only binary/Ghidra findings are
/// lowered to `Low` confidence and appended to `deescalations` so Stage 3b can still restore them
/// if a provenance takeover is detected.
pub fn reconcile_trusted_provider_post_binary(
    artifact: &ExtractedArtifact,
    findings: &mut [Finding],
    deescalations: &mut Vec<TrustedProviderDeescalation>,
) -> PostBinaryTrustedProviderOutcome {
    if has_hard_compromise_invariant_in_findings(artifact, findings) {
        let stage2_restored = restore_trusted_provider_findings(findings, deescalations);
        return PostBinaryTrustedProviderOutcome {
            binary_deescalated: 0,
            stage2_restored,
        };
    }

    let mut binary_deescalated = 0;
    for (idx, f) in findings.iter_mut().enumerate() {
        if is_low_or_medium_binary_capability(f) && f.confidence > Confidence::Low {
            if let Some(original_confidence) = downgrade_for_trusted_provider(f) {
                deescalations.push(TrustedProviderDeescalation {
                    finding_index: idx,
                    original_confidence,
                });
                binary_deescalated += 1;
            }
        }
    }
    PostBinaryTrustedProviderOutcome {
        binary_deescalated,
        stage2_restored: 0,
    }
}

/// Reconcile trusted-provider Layer-2 de-escalations mid-Stage-3b, immediately after
/// metadata-only registry provenance checks (`analyze_registry_provenance`) and before
/// previous-release tarball diffing (`release_diff_can_change_report`).
///
/// When metadata-only provenance emits an unattested takeover signal
/// (`PROVENANCE-PUBLISHER-CHANGE-001` or `PROVENANCE-HOOK-INTRODUCED-001`), restoring
/// Layer-2 de-escalated findings immediately lets `release_diff_can_change_report` and
/// `analyze_release_diff` see the restored strong findings, fetch the previous release,
/// and emit surgical `PROVENANCE-NEW-INDICATOR-001` diff corroboration.
///
/// Unattested metadata takeover findings are also upgraded from `Medium/Medium` to
/// `High/Medium` when a restored strong behavioural finding corroborates them; if
/// subsequent long-standing suppression downgrades those findings,
/// `recheck_behavioural_corroboration` re-grades the provenance findings back to context.
pub fn reconcile_trusted_provider_mid_provenance(
    artifact: &ExtractedArtifact,
    current_findings: &mut [Finding],
    provenance_findings: &mut [Finding],
    deescalations: &mut Vec<TrustedProviderDeescalation>,
) -> PostProvenanceTrustedProviderOutcome {
    let provenance_takeover = has_provenance_takeover_signal(artifact, provenance_findings);
    if !provenance_takeover {
        return PostProvenanceTrustedProviderOutcome::default();
    }

    let findings_restored = restore_trusted_provider_findings(current_findings, deescalations);
    let provenance_upgraded = if findings_restored > 0
        && !crate::provenance::is_provenance_attested(artifact)
        && has_strong_behavioural_finding(current_findings)
    {
        upgrade_provenance_takeover_findings(provenance_findings)
    } else {
        0
    };

    PostProvenanceTrustedProviderOutcome {
        provenance_takeover,
        findings_restored,
        provenance_upgraded,
    }
}

/// Reconcile trusted-provider Layer-2 de-escalations once Stage 3b has appended registry
/// provenance and release-diff findings.
///
/// If an unattested provenance takeover signal (`PROVENANCE-PUBLISHER-CHANGE-001`,
/// `PROVENANCE-HOOK-INTRODUCED-001`, or `High/High` `PROVENANCE-NEW-INDICATOR-001`) fired, all
/// recorded Stage-2/Stage-3 de-escalations are retroactively restored and unattested
/// publisher-change / hook-introduced findings are upgraded to `High/Medium` when a restored
/// strong behavioural finding corroborates them.
pub fn reconcile_trusted_provider_post_provenance(
    artifact: &ExtractedArtifact,
    findings: &mut [Finding],
    deescalations: &mut Vec<TrustedProviderDeescalation>,
) -> PostProvenanceTrustedProviderOutcome {
    let provenance_takeover = has_provenance_takeover_signal(artifact, findings);
    if !provenance_takeover && !has_hard_compromise_invariant_in_findings(artifact, findings) {
        return PostProvenanceTrustedProviderOutcome::default();
    }

    let findings_restored = restore_trusted_provider_findings(findings, deescalations);
    let provenance_upgraded = if findings_restored > 0
        && !crate::provenance::is_provenance_attested(artifact)
        && has_strong_behavioural_finding(findings)
    {
        upgrade_provenance_takeover_findings(findings)
    } else {
        0
    };

    PostProvenanceTrustedProviderOutcome {
        provenance_takeover,
        findings_restored,
        provenance_upgraded,
    }
}

fn has_strong_behavioural_finding(findings: &[Finding]) -> bool {
    findings.iter().any(|f| {
        f.severity >= Severity::High
            && f.confidence >= Confidence::Medium
            && !matches!(
                evidence_class(f),
                EvidenceClass::Provenance | EvidenceClass::Vulnerability | EvidenceClass::Other
            )
    })
}

fn upgrade_provenance_takeover_findings(findings: &mut [Finding]) -> usize {
    let mut upgraded = 0;
    for f in findings.iter_mut() {
        if matches!(
            f.rule_id.as_str(),
            "PROVENANCE-PUBLISHER-CHANGE-001" | "PROVENANCE-HOOK-INTRODUCED-001"
        ) && f.severity == Severity::Medium
            && f.confidence >= Confidence::Medium
            && !f.description.contains("was later judged benign")
        {
            f.severity = Severity::High;
            upgraded += 1;
        }
    }
    upgraded
}

/// Restore findings previously lowered by trusted-provider Layer 2 to their original confidence
/// and remove the `[trusted-provider: de-escalated ...]` annotation. Idempotent.
pub fn restore_trusted_provider_findings(
    findings: &mut [Finding],
    deescalations: &mut Vec<TrustedProviderDeescalation>,
) -> usize {
    let mut restored = 0;
    for rec in deescalations.drain(..) {
        let Some(f) = findings.get_mut(rec.finding_index) else {
            continue;
        };
        let Some(pos) = f.description.find(TRUSTED_PROVIDER_DEESCALATION_MARKER) else {
            continue;
        };
        f.description.truncate(pos);
        while f.description.ends_with(char::is_whitespace) {
            f.description.pop();
        }
        f.confidence = rec.original_confidence;
        restored += 1;
    }
    restored
}

/// Returns true when Stage-3b registry provenance emitted an unattested takeover signal
/// (`PROVENANCE-PUBLISHER-CHANGE-001`, `PROVENANCE-HOOK-INTRODUCED-001`, or surgical
/// `High/High` `PROVENANCE-NEW-INDICATOR-001`).
pub fn has_provenance_takeover_signal(artifact: &ExtractedArtifact, findings: &[Finding]) -> bool {
    if crate::provenance::is_provenance_attested(artifact) {
        return false;
    }
    findings
        .iter()
        .any(is_unattested_provenance_takeover_finding)
}

fn is_unattested_provenance_takeover_finding(f: &Finding) -> bool {
    match f.rule_id.as_str() {
        "PROVENANCE-PUBLISHER-CHANGE-001" | "PROVENANCE-HOOK-INTRODUCED-001" => {
            f.severity >= Severity::Medium && f.confidence >= Confidence::Medium
        }
        "PROVENANCE-NEW-INDICATOR-001" => {
            f.severity >= Severity::High && f.confidence >= Confidence::High
        }
        _ => false,
    }
}

fn is_binary_or_ghidra_rule(rule_id: &str) -> bool {
    rule_id.starts_with("BIN-") || rule_id.starts_with("GHIDRA-")
}

fn is_low_or_medium_binary_capability(f: &Finding) -> bool {
    is_binary_or_ghidra_rule(f.rule_id.as_str()) && f.severity < Severity::High
}

/// De-escalate a finding on a verified-provider artifact to Low confidence so it stays visible in
/// the report but no longer counts as a strong finding or a hard invariant. Never deletes it.
/// Returns the prior confidence if the finding was lowered.
fn downgrade_for_trusted_provider(f: &mut Finding) -> Option<Confidence> {
    let original = f.confidence;
    if original <= Confidence::Low && f.description.contains(TRUSTED_PROVIDER_DEESCALATION_MARKER) {
        return None;
    }
    f.confidence = Confidence::Low;
    if !f.description.contains(TRUSTED_PROVIDER_DEESCALATION_MARKER) {
        f.description = format!(
            "{} {} to Low — publisher identity verified; final judgement deferred to the semantic auditor]",
            f.description.trim_end(),
            TRUSTED_PROVIDER_DEESCALATION_MARKER
        );
    }
    Some(original)
}

/// Layer 1: Check whether any hard supply-chain compromise invariant is present.
pub fn has_hard_compromise_invariant(
    artifact: &ExtractedArtifact,
    combined: &StaticScanOutput,
) -> bool {
    has_hard_compromise_invariant_in_findings(artifact, &combined.findings)
}

/// Layer 1: Check whether any hard supply-chain compromise invariant is present across
/// an arbitrary finding slice (including Stage-3 binary/Ghidra and Stage-3b provenance findings).
pub fn has_hard_compromise_invariant_in_findings(
    artifact: &ExtractedArtifact,
    findings: &[Finding],
) -> bool {
    let provenance_attested = crate::provenance::is_provenance_attested(artifact);
    for f in findings {
        let rid = f.rule_id.as_str();
        if rid.starts_with("DEOBF-")
            || rid.starts_with("YARA-")
            || (is_binary_or_ghidra_rule(rid)
                && f.severity >= Severity::High
                && f.confidence >= Confidence::Medium)
            || (!provenance_attested && is_unattested_provenance_takeover_finding(f))
            || (rid == "MANIFEST-NPM-PHANTOM-DEP-001"
                && !f.title.starts_with("Newly Injected")
                && !f.title.starts_with("Circular Self-Referential")
                && !f.title.contains("Unreferenced"))
            || matches!(
                rid,
                "MANIFEST-NPM-URLDEP-001"
                    | "MANIFEST-PYPI-STEALER-DEPS-001"
                    | "MANIFEST-PYPI-PTH-001"
                    | "MANIFEST-PYC-TAMPER-001"
                    | "MANIFEST-BROKEN-IMPORT-001"
                    | "MANIFEST-TYPOSQUAT-WRAPPER-001"
                    | "MANIFEST-EVAL-DEP-001"
                    | "MANIFEST-HOLLOW-PKG-001"
                    | "AST-TAINT-EXFIL-001"
                    | "AST-ZERODAY-SINK-001"
                    | "AST-PROTOTYPE-POLLUTION-001"
            )
            || (rid == "MANIFEST-IDE-CONFIG-001" && f.severity >= Severity::Medium)
            || (rid == "MANIFEST-IDENTITY-MISMATCH-001" && f.severity == Severity::Critical)
            || (rid == "AST-PARAM-EXFIL-001" && f.severity >= Severity::High)
            || (rid == "MANIFEST-NPM-HOOK-001" && f.severity == Severity::Critical)
        {
            return true;
        }

        let title_lower = f.title.to_ascii_lowercase();
        if title_lower.contains("wiper prompt")
            || title_lower.contains("republishing worm")
            || title_lower.contains("detached background")
            || title_lower.contains("embedded pe")
            || title_lower.contains("silent catch credential")
        {
            return true;
        }
    }

    for file in &artifact.files {
        if file.size_bytes > 262_144 {
            continue;
        }
        let rel_lower = file.relative_path.to_ascii_lowercase();
        let role = antibluff_core::classify_file_role(&file.relative_path, file.kind, true);
        if rel_lower.contains("/node_modules/")
            || rel_lower.starts_with("node_modules/")
            || rel_lower.contains("/sources/")
            || rel_lower.starts_with("sources/")
            || role.is_non_delivery()
            || rel_lower.ends_with(".d.ts")
            || rel_lower.ends_with(".map")
        {
            continue;
        }
        if !matches!(
            file.kind,
            FileKind::JavaScript
                | FileKind::TypeScript
                | FileKind::Python
                | FileKind::Ruby
                | FileKind::Shell
                | FileKind::ManifestJson
        ) {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&file.absolute_path) {
            for url in extract_http_urls(&text) {
                if crate::ast_taint::is_suspicious_or_c2_endpoint(&url) {
                    return true;
                }
            }
        }
    }

    false
}
