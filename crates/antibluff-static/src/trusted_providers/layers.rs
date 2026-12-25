//! Layer 1 hard-compromise gate and Layer 2 operational de-escalation.

mod operational;

use super::verify::extract_http_urls;
use super::{verify_artifact_provenance, VerifiedProviderMatch};
use crate::StaticScanOutput;
use antibluff_core::{Confidence, ExtractedArtifact, FileKind, Finding, Severity};
use std::fs;

/// Perform Two-Layer In-Depth Verification when an artifact belongs to a Verified Trusted Provider:
/// - Layer 1 (Hard Compromise Invariant Gate): Never relaxes any package with obfuscation (`DEOBF-*`),
///   phantom dependencies, `.pth` persistence, YARA hits, High/Critical binary/Ghidra findings
///   (`BIN-*`/`GHIDRA-*`), credential exfiltration, high-risk shell commands (`curl`, `wget`,
///   `npm install -g`, `eval`), wiper prompts, or C2/webhook/IP URLs.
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
    for f in combined.findings.iter_mut() {
        let rid = f.rule_id.as_str();
        let is_operational_ast = matches!(
            rid,
            "AST-INSTALL-EXEC-001"
                | "AST-TAINT-RCE-001"
                | "AST-TOPLEVEL-EXEC-001"
                | "AST-DYNAMIC-IMPORT-001"
        ) || (rid == "AST-PARAM-EXFIL-001"
            && f.severity <= Severity::Medium);

        if is_operational_ast {
            let operationally_safe = f.file_path.as_deref().is_some_and(|fpath| {
                operational::is_script_file_operationally_safe(fpath, artifact, &verified)
            });
            if operationally_safe {
                downgrade_for_trusted_provider(f);
            }
            continue;
        }

        if verified.ecosystem == "browser_extension"
            && matches!(
                rid,
                "MANIFEST-EXT-DEBUGGER-001"
                    | "MANIFEST-EXT-COOKIES-001"
                    | "MANIFEST-EXT-ALLURLS-001"
                    | "MANIFEST-EXT-NATIVE-001"
            )
        {
            downgrade_for_trusted_provider(f);
            continue;
        }

        if rid == "MANIFEST-NPM-HOOK-001" && hooks_verified_safe {
            downgrade_for_trusted_provider(f);
            continue;
        }

        if is_low_or_medium_binary_capability(f) && f.confidence > Confidence::Low {
            downgrade_for_trusted_provider(f);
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
    if has_hard_compromise_invariant_in_findings(artifact, findings) {
        return 0;
    }
    let mut lowered = 0;
    for f in findings.iter_mut() {
        if is_low_or_medium_binary_capability(f) && f.confidence > Confidence::Low {
            downgrade_for_trusted_provider(f);
            lowered += 1;
        }
    }
    lowered
}

fn is_binary_or_ghidra_rule(rule_id: &str) -> bool {
    rule_id.starts_with("BIN-") || rule_id.starts_with("GHIDRA-")
}

fn is_low_or_medium_binary_capability(f: &Finding) -> bool {
    is_binary_or_ghidra_rule(f.rule_id.as_str()) && f.severity < Severity::High
}

/// De-escalate a finding on a verified-provider artifact to Low confidence so it stays visible in
/// the report but no longer counts as a strong finding or a hard invariant. Never deletes it.
fn downgrade_for_trusted_provider(f: &mut Finding) {
    f.confidence = Confidence::Low;
    const MARKER: &str = "[trusted-provider: de-escalated";
    if !f.description.contains(MARKER) {
        f.description = format!(
            "{} {} to Low — publisher identity verified; final judgement deferred to the semantic auditor]",
            f.description.trim_end(),
            MARKER
        );
    }
}

/// Layer 1: Check whether any hard supply-chain compromise invariant is present.
pub fn has_hard_compromise_invariant(
    artifact: &ExtractedArtifact,
    combined: &StaticScanOutput,
) -> bool {
    has_hard_compromise_invariant_in_findings(artifact, &combined.findings)
}

/// Layer 1: Check whether any hard supply-chain compromise invariant is present across
/// an arbitrary finding slice (including Stage-3 binary and Ghidra findings).
pub fn has_hard_compromise_invariant_in_findings(
    artifact: &ExtractedArtifact,
    findings: &[Finding],
) -> bool {
    for f in findings {
        let rid = f.rule_id.as_str();
        if rid.starts_with("DEOBF-")
            || rid.starts_with("YARA-")
            || (is_binary_or_ghidra_rule(rid)
                && f.severity >= Severity::High
                && f.confidence >= Confidence::Medium)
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
