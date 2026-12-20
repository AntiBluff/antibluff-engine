//! Release-vs-previous diffing: long-standing suppression, placeholder de-escalation,
//! behavioural corroboration, and hook inline-payload checks.

mod deescalate;
mod hooks;
mod paths;
mod suppress;

use super::registry::{is_provenance_attested, parse_ts, provenance_finding};
use antibluff_core::{
    evidence_class, Confidence, EvidenceClass, ExtractedArtifact, Finding, Severity,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};

pub use deescalate::{deescalate_established_placeholders, deescalate_verified_year_old_release};
pub use hooks::{hook_command_has_inline_payload, recheck_behavioural_corroboration};
pub use paths::release_diff_can_change_report;
pub(super) use paths::{finding_key, is_release_noise_path, is_strong, normalize_rel_path};
pub use suppress::{suppress_long_standing, LONG_STANDING_MARK, UNCHANGED_CREDENTIAL_MARK};

/// Outcome of comparing the scanned release with the one published before it.
#[derive(Debug, Default)]
pub struct ReleaseDiffOutcome {
    pub findings: Vec<Finding>,
    /// Number of current findings downgraded because the identical finding already existed in an
    /// established previous release.
    pub suppressed: usize,
    pub added_files: usize,
    pub modified_files: usize,
    pub removed_files: usize,
}

/// Compare the current release with the previous one: emit a corroborating finding when strong
/// indicators live in code introduced by this release, and downgrade capability findings that an
/// established previous release already carried unchanged.
pub fn analyze_release_diff(
    current: &ExtractedArtifact,
    previous: &ExtractedArtifact,
    current_findings: &mut [Finding],
    previous_findings: &[Finding],
    now: DateTime<Utc>,
) -> ReleaseDiffOutcome {
    let mut outcome = ReleaseDiffOutcome::default();
    let attested = is_provenance_attested(current);

    let cur_files: BTreeMap<String, &str> = current
        .files
        .iter()
        .filter(|f| !is_release_noise_path(&f.relative_path))
        .map(|f| (normalize_rel_path(&f.relative_path), f.sha256.as_str()))
        .collect();
    let prev_files: BTreeMap<String, &str> = previous
        .files
        .iter()
        .filter(|f| !is_release_noise_path(&f.relative_path))
        .map(|f| (normalize_rel_path(&f.relative_path), f.sha256.as_str()))
        .collect();

    let mut changed: BTreeSet<String> = BTreeSet::new();
    for (path, sha) in &cur_files {
        match prev_files.get(path) {
            None => {
                outcome.added_files += 1;
                changed.insert(path.clone());
            }
            Some(prev_sha) if prev_sha != sha => {
                outcome.modified_files += 1;
                changed.insert(path.clone());
            }
            _ => {}
        }
    }
    outcome.removed_files = prev_files
        .keys()
        .filter(|p| !cur_files.contains_key(*p))
        .count();

    let total = cur_files.len().max(1);
    let surgical = changed.len() <= std::cmp::max(5, total / 10) && !changed.is_empty();

    let prev_keys: BTreeSet<(String, String, String)> =
        previous_findings.iter().map(finding_key).collect();
    let prev_version = current
        .metadata
        .get("previous_version")
        .and_then(|v| v.as_str())
        .unwrap_or(previous.resolved_version.as_str());

    let mut introduced: Vec<String> = Vec::new();
    for f in current_findings.iter() {
        if !is_strong(f) {
            continue;
        }
        if !matches!(
            evidence_class(f),
            EvidenceClass::InstallHook
                | EvidenceClass::CredentialExfiltration
                | EvidenceClass::CodeExecution
                | EvidenceClass::Obfuscation
                | EvidenceClass::BinaryCapability
                | EvidenceClass::HardInvariant
        ) {
            continue;
        }
        let Some(path) = f.file_path.as_deref().map(normalize_rel_path) else {
            continue;
        };
        if prev_keys.contains(&finding_key(f)) || !changed.contains(&path) {
            continue;
        }
        introduced.push(format!("{} in {}", f.rule_id, path));
    }
    introduced.sort();
    introduced.dedup();
    if !introduced.is_empty() {
        let (sev, conf) = if attested {
            (Severity::Medium, Confidence::Medium)
        } else if surgical {
            (Severity::High, Confidence::High)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        let sample: Vec<&str> = introduced.iter().take(6).map(String::as_str).collect();
        outcome.findings.push(provenance_finding(
            "PROVENANCE-NEW-INDICATOR-001",
            "Strong Indicator Introduced Since the Previous Release",
            format!(
                "{} strong indicator(s) in version {} of '{}' do not exist in {} and live in files this release added or modified ({} added, {} modified, {} removed out of {} tracked files): {}.{}",
                introduced.len(),
                current.resolved_version,
                current.resolved_name,
                prev_version,
                outcome.added_files,
                outcome.modified_files,
                outcome.removed_files,
                total,
                sample.join("; "),
                if surgical {
                    " The change set is surgical (a few files in an otherwise identical package), which is the footprint of an injected payload rather than a normal release."
                } else if attested {
                    " The release carries a provenance attestation, so this is reported as context only."
                } else {
                    " The release changes many files, so this may simply be a large legitimate update."
                }
            ),
            sev,
            conf,
            Some(sample.join(" | ")),
        ));
    }

    outcome.suppressed = suppress_long_standing(
        current,
        previous,
        parse_ts(current.metadata.get("previous_published_at")),
        current_findings,
        previous_findings,
        now,
    );

    outcome
}
