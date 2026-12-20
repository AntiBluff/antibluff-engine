//! Doubt + second-signal corroboration (`JEV-AUDIT-CORROBORATED`).

use super::*;

/// Files whose flagged behaviour an established earlier release already had: every static
/// finding on them that would matter was lowered as long-standing by the release comparison.
/// What Jev is unsure about there is the package as it has been for a month or more, not
/// something this release brought, so it is not a doubt the corroboration rule acts on.
pub(super) fn long_standing_files(findings: &[Finding]) -> HashSet<&str> {
    let mut lowered: HashSet<&str> = HashSet::new();
    let mut live: HashSet<&str> = HashSet::new();
    for finding in findings {
        let Some(path) = finding.file_path.as_deref() else {
            continue;
        };
        if finding
            .description
            .contains(antibluff_static::provenance::LONG_STANDING_MARK)
        {
            lowered.insert(path);
        } else if finding.severity >= Severity::Medium && finding.confidence >= Confidence::Medium {
            live.insert(path);
        }
    }
    lowered.retain(|path| !live.contains(path));
    lowered
}

/// A static finding that counts as a second signal next to Jev's doubt: MEDIUM or worse, not
/// lowered to LOW confidence, not already demoted by the file-role system, and about behaviour
/// or packaging rather than a known vulnerability, a permission or provenance. An install hook
/// that only runs the native build toolchain (`node-gyp rebuild`) is not one: every compiled
/// package has it. A finding capped to its file's non-delivery role (`test/`, coverage output,
/// vendored code) is not one either: the role system already judged that consumers never
/// execute the file, so it cannot be the second voice that blocks the package.
pub(super) fn is_static_second_signal(finding: &Finding) -> bool {
    finding.severity >= Severity::Medium
        && finding.confidence >= Confidence::Medium
        && !finding
            .title
            .ends_with(antibluff_static::manifests::NATIVE_BUILD_HOOK_SUFFIX)
        && !finding
            .description
            .contains(antibluff_static::ast_taint::ROLE_CAPPED_MARK)
        && matches!(
            evidence_class(finding),
            EvidenceClass::InstallHook
                | EvidenceClass::CodeExecution
                | EvidenceClass::CredentialExfiltration
                | EvidenceClass::Obfuscation
                | EvidenceClass::BinaryCapability
                | EvidenceClass::ManifestAnomaly
        )
}

/// A second signal read off the manifest rather than off code: an install hook the manifest
/// declares, or a manifest that is broken or inconsistent.
pub(super) fn is_manifest_signal(finding: &Finding) -> bool {
    finding.engine == DetectionEngine::ManifestAudit
        && matches!(
            evidence_class(finding),
            EvidenceClass::InstallHook | EvidenceClass::ManifestAnomaly
        )
}

/// Jev's doubt about a package it neither flagged nor cleared.
#[derive(Clone, Copy)]
pub(super) struct Doubt<'a> {
    /// Highest broad answer, and the unit that got it. `None` when nothing was answered.
    pub(super) broad: Option<(f64, &'a AuditUnit)>,
    /// Highest answer to any behaviour question.
    pub(super) behaviour: f64,
}

/// What the corroboration rule needs. See `JevConfig` for the three thresholds.
#[derive(Clone, Copy)]
pub(super) struct Thresholds {
    pub(super) static_above: f64,
    pub(super) manifest_above: f64,
    pub(super) llm_above: f64,
}

/// A behaviour answer this high counts as doubt for a LOW-confidence verdict of the
/// generative auditor when the broad answer is below `llm_above` but not low: Jev saw the
/// behaviour and was not sure the code is benign.
pub(super) const BEHAVIOUR_DOUBT: f64 = 0.6;
/// The broad answer the behaviour route needs. Below it Jev read the behaviour and still
/// called the code benign.
pub(super) const BEHAVIOUR_DOUBT_BROAD: f64 = 0.3;

/// For a package whose publisher identity is verified against the trusted catalogs, a
/// static second signal corroborates doubt only above this. The verified publisher's
/// operational static findings were already de-escalated by the trusted verification, so
/// they are a weaker second signal; capability-tool code from an established, verified
/// publisher (Docker clients, ML runtimes, hook managers) routinely draws mid-range doubt
/// that must not pair with them into a blocking verdict.
pub(super) const TRUSTED_CORROBORATION_FLOOR: f64 = 0.6;

/// The corroboration finding, or `None` when no second signal backs the doubt.
///
/// - A finding of the generative auditor about malicious behaviour, MEDIUM or worse in severity
///   and confidence, needs no further doubt: Jev did not clear the package.
/// - The same finding at LOW confidence needs Jev's broad answer above `llm_above`, or a
///   behaviour answer of at least `BEHAVIOUR_DOUBT` with a broad answer of at least
///   `BEHAVIOUR_DOUBT_BROAD`.
/// - A vulnerability is never a second signal, whoever reports it. A bug in a library is
///   not evidence that the package is malware.
/// - A static finding about the manifest needs the broad answer above `manifest_above`.
/// - Any other static finding needs it above `static_above`.
pub(super) fn corroborate(
    doubt: Doubt<'_>,
    prior: &[Finding],
    escalation: &[Finding],
    thresholds: Thresholds,
) -> Option<(SecondSignal, Finding)> {
    let broad = doubt.broad.map(|(broad, _)| broad);
    let above = |threshold: f64| broad.is_some_and(|b| b > threshold);
    let from_llm = escalation
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .filter(|f| {
            f.category != ThreatCategory::ZeroDayVulnerability
                && f.category != ThreatCategory::KnownCve
        })
        .filter(|f| {
            f.confidence >= Confidence::Medium
                || above(thresholds.llm_above)
                || (thresholds.llm_above < 1.0
                    && doubt.behaviour >= BEHAVIOUR_DOUBT
                    && broad.is_some_and(|b| b >= BEHAVIOUR_DOUBT_BROAD))
        })
        .max_by_key(|f| (f.severity, f.confidence));
    let from_static = || {
        prior
            .iter()
            .filter(|f| is_static_second_signal(f))
            .filter(|f| {
                above(if is_manifest_signal(f) {
                    thresholds.manifest_above
                } else {
                    thresholds.static_above
                })
            })
            .max_by_key(|f| (f.severity, f.confidence))
    };
    let (signal, second) = match from_llm {
        Some(finding) => (SecondSignal::GenerativeAuditor, finding),
        None => (SecondSignal::StaticFinding, from_static()?),
    };

    let second_where = second
        .file_path
        .as_deref()
        .map(|path| format!(" in {path}"))
        .unwrap_or_default();
    let second_text = match signal {
        SecondSignal::GenerativeAuditor => format!(
            "the generative auditor reported \"{}\" ({} severity){}",
            second.title, second.severity, second_where
        ),
        SecondSignal::StaticFinding => format!(
            "static analysis reported {} \"{}\" ({} severity){}",
            second.rule_id, second.title, second.severity, second_where
        ),
    };
    let description = match doubt.broad {
        Some((broad, unit)) => format!(
            "Jev could not clear this package: {} lines {}-{} has a {:.2} probability of being malicious. Independently, {}. Neither signal blocks on its own; together they call for review before installing.",
            unit.file_path, unit.start_line, unit.end_line, broad, second_text
        ),
        None => format!(
            "Jev could not clear this package. Independently, {}. Neither signal blocks on its own; together they call for review before installing.",
            second_text
        ),
    };
    let (file_path, start_line, end_line) = match doubt.broad {
        Some((_, unit)) => (
            Some(unit.file_path.clone()),
            Some(unit.start_line),
            Some(unit.end_line),
        ),
        None => (second.file_path.clone(), second.start_line, second.end_line),
    };
    let file_kind = if file_path.as_deref() == second.file_path.as_deref() {
        second.file_kind
    } else {
        None
    };
    Some((
        signal,
        Finding {
            rule_id: "JEV-AUDIT-CORROBORATED".to_string(),
            title: "Unresolved audit doubt backed by a second signal".to_string(),
            description,
            severity: Severity::High,
            confidence: Confidence::Medium,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::LlmSemanticAuditor,
            file_path,
            file_kind,
            start_line,
            end_line,
            evidence_snippet: second.evidence_snippet.clone(),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Review the named code before installing. If it is legitimate, mark the package safe."
                    .to_string(),
            ),
        },
    ))
}
