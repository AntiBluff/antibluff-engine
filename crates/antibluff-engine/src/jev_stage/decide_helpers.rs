//! Verdict bookkeeping: overrules, unchanged credentials, quiet/undoubted rounds.

use super::*;

/// Which second signal backed Jev's doubt. The number is what `timings["jev_corroborated"]`
/// reports; 0 means the rule did not fire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SecondSignal {
    StaticFinding = 1,
    GenerativeAuditor = 2,
}

pub(super) fn blocks(findings: &[Finding]) -> bool {
    matches!(
        ScanReport::compute_score_and_verdict(findings).1,
        RiskVerdict::Suspicious | RiskVerdict::MaliciousOrCritical
    )
}

/// True when `findings` still block even if every overrulable heuristic finding (and every
/// non-hard unchanged-credential finding) were lowered to `Confidence::Low`.
pub(super) fn unconditionally_blocked(findings: &[Finding]) -> bool {
    let mut hypothetical = findings.to_vec();
    for f in &mut hypothetical {
        if is_overrulable(f)
            || (!antibluff_core::is_hard_invariant(f)
                && f.description
                    .contains(antibluff_static::provenance::UNCHANGED_CREDENTIAL_MARK))
        {
            f.confidence = Confidence::Low;
        }
    }
    blocks(&hypothetical)
}

/// Capability-only browser-extension manifest rules (`cookies`, `nativeMessaging`,
/// `clipboardRead`, network interception/proxy) that emit focused `manifest.json` + JS call-site
/// slices so Stage 4 can corroborate or clear them after reading the extension code.
pub(super) fn is_overrulable_extension_capability(finding: &Finding) -> bool {
    finding.engine == DetectionEngine::ManifestAudit
        && matches!(
            finding.rule_id.as_str(),
            "MANIFEST-EXT-COOKIES-001"
                | "MANIFEST-EXT-NATIVE-001"
                | "MANIFEST-EXT-CLIPBOARD-001"
                | "MANIFEST-EXT-MITB-001"
        )
}

/// A heuristic finding about code that Jev may overrule: MEDIUM or worse and not already
/// lowered, raised by a pattern engine (taint, de-obfuscation, signatures), a code-level
/// capability manifest rule (e.g. `DangerousPermission` on a JS/TS plugin bundle that emits
/// a slice for Jev to read), or a capability-only browser-extension permission rule paired with
/// Stage-4 slices, and not a hard indicator. Binary, advisory, provenance, CSP/vulnerability, and
/// non-capability manifest findings are never overruled.
pub(super) fn is_overrulable(finding: &Finding) -> bool {
    let is_code_capability_manifest_rule = finding.engine == DetectionEngine::ManifestAudit
        && finding.category == ThreatCategory::DangerousPermission
        && finding.file_path.as_deref().is_some_and(|p| {
            let lower = p.to_ascii_lowercase();
            lower.ends_with(".js")
                || lower.ends_with(".mjs")
                || lower.ends_with(".cjs")
                || lower.ends_with(".ts")
                || lower.ends_with(".tsx")
                || lower.ends_with(".jsx")
        });
    finding.severity >= Severity::Medium
        && finding.confidence >= Confidence::Medium
        && (matches!(
            finding.engine,
            DetectionEngine::AstTaint
                | DetectionEngine::Deobfuscator
                | DetectionEngine::YaraSignature
        ) || is_code_capability_manifest_rule
            || is_overrulable_extension_capability(finding))
        && !antibluff_core::is_hard_invariant(finding)
        && !strips_quarantine(finding)
        && !(finding.rule_id == "YARA-EXFIL-001" && finding.confidence >= Confidence::High)
        && !is_non_overrulable_hard_ast(finding)
        && finding.file_path.is_some()
        && !antibluff_core::is_native_binary_finding(finding)
}

/// High-specificity behavioral AST findings that carry the same hard-indicator precision as
/// `YARA-EXFIL-001` or `strips_quarantine`, and frequently occur inside large bundles or
/// compact redirectors/worms where a local slice can appear benign to the semantic auditor.
pub(super) fn is_non_overrulable_hard_ast(finding: &Finding) -> bool {
    (finding.rule_id == "AST-TAINT-EXFIL-001"
        && finding.severity >= Severity::Critical
        && finding.title.contains("OAST Exfiltration Endpoint"))
        || (finding.rule_id == "AST-TAINT-RCE-001" && finding.title.contains("Republishing Worm"))
        || (finding.rule_id == "AST-TAINT-EXFIL-001"
            && finding.title.contains("Browser Phishing Redirector"))
}

/// The flagged code strips the macOS quarantine attribute from a file (`xattr -c`, `xattr -d
/// com.apple.quarantine`), which is how a downloaded binary is made to run without the
/// Gatekeeper check. The launcher that does it reads as benign; what it launches is a binary
/// Jev cannot read. Such a finding is never overruled.
pub(super) fn strips_quarantine(finding: &Finding) -> bool {
    [
        Some(finding.description.as_str()),
        finding.evidence_snippet.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|text| text.contains("xattr -") || text.contains("com.apple.quarantine"))
}

/// Jev answered for every unit of the round and is alarmed by none. True for a round with no
/// unit.
pub(super) fn round_is_unalarmed(units: &[AuditUnit], round: &RoundResult) -> bool {
    units.len() == round.verdicts.len()
        && round.verdicts.iter().all(|verdict| {
            verdict.failed_requests == 0
                && verdict.max_broad.is_some_and(|broad| broad <= UNALARMED)
        })
}

/// Credential findings the release comparison marked: an established release already had the
/// identical finding on a byte-identical file. See
/// [`antibluff_static::provenance::UNCHANGED_CREDENTIAL_MARK`].
pub(super) fn unchanged_credential_findings(findings: &[Finding]) -> Vec<usize> {
    findings
        .iter()
        .enumerate()
        .filter(|(_, finding)| {
            finding.confidence > Confidence::Low
                && finding
                    .description
                    .contains(antibluff_static::provenance::UNCHANGED_CREDENTIAL_MARK)
                && !antibluff_core::is_hard_invariant(finding)
        })
        .map(|(index, _)| index)
        .collect()
}

/// Jev read all of this unit and saw nothing in it: every part was sent and answered, the
/// broad answer is at or below the clear cut and no behaviour answer is a clear yes. A strong
/// static finding linked to the unit makes its verdict undecided; this looks at the answers.
pub(super) fn is_quiet(unit: &AuditUnit, verdict: &UnitVerdict) -> bool {
    is_undoubted(unit, verdict)
        && verdict
            .max_behaviour
            .is_none_or(|behaviour| behaviour < YES)
}

/// Jev read all of this unit and does not doubt it: the same as [`is_quiet`] without the
/// behaviour answers. A file that runs commands or reads a credential has a behaviour; that
/// says what the file is able to do, not that Jev thinks it hostile.
pub(super) fn is_undoubted(unit: &AuditUnit, verdict: &UnitVerdict) -> bool {
    !unit.code_truncated
        && verdict.failed_requests == 0
        && verdict.parts_sent == verdict.parts
        && verdict.max_broad.is_some_and(|broad| broad <= CLEAR)
}

/// Whether Jev doubts no unit of a round. True for a round with no unit.
pub(super) fn round_is_undoubted(units: &[AuditUnit], round: &RoundResult) -> bool {
    units.len() == round.verdicts.len()
        && units
            .iter()
            .zip(&round.verdicts)
            .all(|(unit, verdict)| is_undoubted(unit, verdict))
}

/// The findings Jev overrules, given that it doubts no unit of either round: each heuristic
/// finding whose own code Jev read, in a slice or a swept file, and found quiet. One linked
/// unit that is not quiet and the finding stands. `slices` are the slices behind `units`, in
/// the same order.
pub(super) fn overruled_findings(
    findings: &[Finding],
    slices: &[SuspiciousSlice],
    units: &[AuditUnit],
    round1: &RoundResult,
    swept: &[AuditUnit],
    round2: &RoundResult,
) -> Vec<usize> {
    findings
        .iter()
        .enumerate()
        .filter(|(_, finding)| {
            if !is_overrulable(finding) {
                return false;
            }
            let mut linked = 0;
            let mut quiet = true;
            for ((slice, unit), verdict) in slices.iter().zip(units).zip(&round1.verdicts) {
                if antibluff_llm::finding_linked_to_slice(finding, slice) {
                    linked += 1;
                    quiet &= is_quiet(unit, verdict);
                }
            }
            for (unit, verdict) in swept.iter().zip(&round2.verdicts) {
                if finding.file_path.as_deref() == Some(unit.file_path.as_str()) {
                    linked += 1;
                    quiet &= is_quiet(unit, verdict);
                }
            }
            linked > 0 && quiet
        })
        .map(|(index, _)| index)
        .collect()
}

/// Medium-confidence heuristic findings overruled by two-model consensus: Jev read the
/// linked slice in full without doubt (`broad <= CLEAR`) AND the escalation generative
/// auditor audited that unit (`preferred_ids`) and returned zero malicious/vulnerable findings.
pub(super) fn consensus_overruled_findings(
    findings: &[Finding],
    slices: &[SuspiciousSlice],
    units: &[AuditUnit],
    round1: &RoundResult,
    preferred_ids: &[String],
) -> Vec<usize> {
    findings
        .iter()
        .enumerate()
        .filter(|(_, finding)| {
            if !is_overrulable(finding)
                || (finding.confidence != Confidence::Medium
                    && !is_overrulable_extension_capability(finding))
            {
                return false;
            }
            let mut linked = 0;
            let mut agreed_benign = true;
            for ((slice, unit), verdict) in slices.iter().zip(units).zip(&round1.verdicts) {
                if antibluff_llm::finding_linked_to_slice(finding, slice) {
                    linked += 1;
                    let llm_audited_clean = preferred_ids.contains(&unit.id);
                    agreed_benign &= is_quiet(unit, verdict)
                        || (is_undoubted(unit, verdict) && llm_audited_clean);
                }
            }
            linked > 0 && agreed_benign
        })
        .map(|(index, _)| index)
        .collect()
}

/// Lower the findings at `indexes` to LOW confidence and say why (`mark`), then re-grade the
/// provenance findings that stood only next to them.
pub(super) fn lower_findings(findings: &mut [Finding], indexes: &[usize], mark: &str) {
    let mut lowered = false;
    for &index in indexes {
        let Some(finding) = findings.get_mut(index) else {
            continue;
        };
        if finding.confidence > Confidence::Low {
            finding.confidence = Confidence::Low;
            finding.description.push_str(mark);
            lowered = true;
        }
    }
    if lowered {
        antibluff_static::provenance::recheck_behavioural_corroboration(findings);
    }
}

/// Lower the findings Jev overruled ([`JevStage::overruled`]).
pub(crate) fn apply_overrules(findings: &mut [Finding], overruled: &[usize]) {
    lower_findings(findings, overruled, OVERRULED_MARK);
}

/// Lower the long-standing credential findings ([`JevStage::unchanged_credentials`]).
pub(crate) fn apply_unchanged_credentials(findings: &mut [Finding], indexes: &[usize]) {
    lower_findings(findings, indexes, UNCHANGED_CREDENTIAL_LOWERED_MARK);
}

/// The unit Jev was least sure about, with its broad answer, leaving out the files in
/// `settled`. `None` when nothing was answered.
pub(super) fn strongest_doubt<'a>(
    rounds: &[(&'a [AuditUnit], &'a [UnitVerdict])],
    settled: &HashSet<&str>,
) -> Option<(f64, &'a AuditUnit)> {
    let mut best: Option<(f64, &AuditUnit)> = None;
    for (units, verdicts) in rounds {
        for (unit, verdict) in units.iter().zip(verdicts.iter()) {
            if settled.contains(unit.file_path.as_str()) {
                continue;
            }
            let Some(broad) = verdict.max_broad else {
                continue;
            };
            if best.is_none_or(|(top, _)| broad > top) {
                best = Some((broad, unit));
            }
        }
    }
    best
}
