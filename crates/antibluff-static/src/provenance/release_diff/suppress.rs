//! Long-standing finding suppression against an established reference release.

use super::paths::{file_name, finding_key, is_release_noise_path, is_strong, normalize_rel_path};
use crate::provenance::registry::{ESTABLISHED_MIN_VERSIONS, ESTABLISHED_PREVIOUS_MIN_AGE_DAYS};
use antibluff_core::{evidence_class, Confidence, EvidenceClass, ExtractedArtifact, Finding};
use chrono::{DateTime, Duration, Utc};
use std::collections::{BTreeMap, BTreeSet};

/// Marks a credential finding that an established release already had on an unchanged file.
/// The static stage never lowers such a finding by itself; see [`suppress_long_standing`].
pub const UNCHANGED_CREDENTIAL_MARK: &str = "[provenance: this credential finding is also in ";
/// How the description of a finding lowered by [`suppress_long_standing`] says so.
pub const LONG_STANDING_MARK: &str = "[provenance: identical finding present in ";

/// Lower heuristic findings that `reference`, an earlier release of the same package, already
/// carried, when that release has been public for a month and the package has real history.
/// Returns the number of findings lowered to Low confidence.
pub fn suppress_long_standing(
    current: &ExtractedArtifact,
    reference: &ExtractedArtifact,
    reference_published_at: Option<DateTime<Utc>>,
    current_findings: &mut [Finding],
    reference_findings: &[Finding],
    now: DateTime<Utc>,
) -> usize {
    let age_ok = reference_published_at.is_some_and(|ts| {
        now.signed_duration_since(ts) >= Duration::days(ESTABLISHED_PREVIOUS_MIN_AGE_DAYS)
    });
    let history_ok = current
        .metadata
        .get("version_count")
        .and_then(|v| v.as_u64())
        .is_some_and(|c| c >= ESTABLISHED_MIN_VERSIONS);
    if !age_ok || !history_ok {
        return 0;
    }
    fn tracked(a: &ExtractedArtifact) -> BTreeMap<String, &str> {
        a.files
            .iter()
            .filter(|f| !is_release_noise_path(&f.relative_path))
            .map(|f| (normalize_rel_path(&f.relative_path), f.sha256.as_str()))
            .collect()
    }
    let cur_files = tracked(current);
    let ref_files = tracked(reference);
    let ref_keys: BTreeSet<(String, String, String)> =
        reference_findings.iter().map(finding_key).collect();
    let ref_sibling_keys: BTreeSet<(String, String, String)> = reference_findings
        .iter()
        .filter(|f| evidence_class(f) == EvidenceClass::BinaryCapability)
        .filter_map(|f| {
            let path = normalize_rel_path(f.file_path.as_deref()?);
            Some((
                f.rule_id.clone(),
                f.title.clone(),
                file_name(&path).to_string(),
            ))
        })
        .collect();

    let mut suppressed = 0;
    for f in current_findings.iter_mut() {
        if !is_strong(f) {
            continue;
        }
        let class = evidence_class(f);
        if !matches!(
            class,
            EvidenceClass::InstallHook
                | EvidenceClass::BinaryCapability
                | EvidenceClass::ManifestAnomaly
                | EvidenceClass::CodeExecution
                | EvidenceClass::Obfuscation
                | EvidenceClass::CredentialExfiltration
        ) {
            continue;
        }
        let path = f.file_path.as_deref().map(normalize_rel_path);
        if class == EvidenceClass::CredentialExfiltration {
            let unchanged = path.as_ref().is_some_and(|p| {
                cur_files
                    .get(p)
                    .is_some_and(|sha| ref_files.get(p) == Some(sha))
            });
            if unchanged
                && ref_keys.contains(&finding_key(f))
                && !antibluff_core::is_hard_invariant(f)
                && !f.description.contains(UNCHANGED_CREDENTIAL_MARK)
            {
                f.description.push_str(&format!(
                    " {}{} (published >{} days ago), in a file that is byte-identical there; it stays evidence unless the audit stage read the package and is not alarmed either]",
                    UNCHANGED_CREDENTIAL_MARK,
                    reference.resolved_version,
                    ESTABLISHED_PREVIOUS_MIN_AGE_DAYS
                ));
            }
            continue;
        }
        let unchanged_file = match path.as_ref() {
            Some(p) => match cur_files.get(p) {
                Some(sha) => ref_files.get(p) == Some(sha),
                None => true,
            },
            None => true,
        };
        let in_reference = ref_keys.contains(&finding_key(f));
        let rebuilt_binary = class == EvidenceClass::BinaryCapability
            && path.as_ref().is_some_and(|p| ref_files.contains_key(p));
        let sibling_build = class == EvidenceClass::BinaryCapability
            && path.as_ref().is_some_and(|p| {
                !ref_files.contains_key(p)
                    && ref_sibling_keys.contains(&(
                        f.rule_id.clone(),
                        f.title.clone(),
                        file_name(p).to_string(),
                    ))
            });
        if in_reference && (unchanged_file || rebuilt_binary) || sibling_build {
            f.confidence = Confidence::Low;
            f.description.push_str(&format!(
                " {}{} (published >{} days ago){}; treated as long-standing behaviour, not a change in this release]",
                LONG_STANDING_MARK,
                reference.resolved_version,
                ESTABLISHED_PREVIOUS_MIN_AGE_DAYS,
                if sibling_build {
                    ", on the same binary built for other platforms"
                } else if unchanged_file {
                    ""
                } else {
                    ", in a binary rebuilt since"
                }
            ));
            suppressed += 1;
        } else {
            tracing::info!(
                "Not long-standing vs {}: {} in {} ({})",
                reference.resolved_version,
                f.rule_id,
                path.as_deref().unwrap_or("-"),
                if in_reference {
                    "file changed"
                } else {
                    "finding is new"
                }
            );
        }
    }
    suppressed
}
