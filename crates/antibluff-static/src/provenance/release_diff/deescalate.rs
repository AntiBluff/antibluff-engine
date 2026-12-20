//! Placeholder and verified-year-old release de-escalation rules.

use super::paths::is_strong;
use crate::provenance::registry::{
    parse_ts, ESTABLISHED_MIN_VERSIONS, ESTABLISHED_NAME_MIN_AGE_DAYS,
    LONG_STANDING_NAME_MIN_AGE_DAYS,
};
use antibluff_core::{evidence_class, Confidence, EvidenceClass, ExtractedArtifact, Finding};
use chrono::{DateTime, Duration, Utc};
use std::collections::BTreeSet;

/// Titles of `MANIFEST-*` findings that say only "this package is an empty shell".
fn is_placeholder_shape(f: &Finding) -> bool {
    match f.rule_id.as_str() {
        "MANIFEST-HOLLOW-PKG-001" => {
            matches!(
                f.title.as_str(),
                "Hollow npm Stub / Placeholder Package (Zero Code Files)"
                    | "Hollow PyPI Archive with Zero Non-Empty Python Modules"
                    | "Hollow PyPI Package with Zero Python Modules (Typosquat / Lure)"
                    | "Dummy, PoC, or Unconfigured Template PyPI Package"
            ) || f
                .title
                .starts_with("Minimal Typosquat / Placeholder Stub Package")
                || f.title
                    .starts_with("Hollow or Broken npm Package Entrypoint")
        }
        "MANIFEST-NPM-PHANTOM-DEP-001" => {
            f.title == "Hollow Stub Package with 100% Unreferenced Runtime Dependencies"
                || f.title
                    .starts_with("Majority Unreferenced Runtime Dependencies")
        }
        "MANIFEST-BROKEN-IMPORT-001" => f
            .title
            .starts_with("Broken PyPI Console Script Entrypoint Target"),
        "MANIFEST-NPM-URLDEP-001" => f.title.starts_with("Unpinned Remote URL Dependency"),
        _ => false,
    }
}

/// Lower "empty shell" findings on a package name with real history.
pub fn deescalate_established_placeholders(
    artifact: &ExtractedArtifact,
    findings: &mut [Finding],
    now: DateTime<Utc>,
) -> usize {
    let meta = &artifact.metadata;
    let version_count = meta
        .get("version_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let first_published = parse_ts(meta.get("first_published_at"));
    let is_day_zero_burst = first_published
        .zip(parse_ts(meta.get("published_at")))
        .is_some_and(|(first, pub_at)| pub_at.signed_duration_since(first) < Duration::days(7));
    let major_version = artifact
        .resolved_version
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let is_semver_pump_burst = is_day_zero_burst && (version_count >= 4 || major_version >= 2);
    let old_enough = first_published.is_some_and(|first| {
        now.signed_duration_since(first) >= Duration::days(ESTABLISHED_NAME_MIN_AGE_DAYS)
    });
    let history_ok = version_count >= ESTABLISHED_MIN_VERSIONS && !is_day_zero_burst;
    let long_standing_name = first_published.is_some_and(|first| {
        now.signed_duration_since(first) >= Duration::days(LONG_STANDING_NAME_MIN_AGE_DAYS)
    }) && !(is_day_zero_burst
        && major_version >= 2
        && version_count < ESTABLISHED_MIN_VERSIONS);
    let verified_live_settled = meta.get("registry_verified_live").and_then(|v| v.as_bool())
        == Some(true)
        && !is_semver_pump_burst
        && first_published
            .is_some_and(|first| now.signed_duration_since(first) >= Duration::days(60));
    if !(old_enough && history_ok || long_standing_name || verified_live_settled) {
        return 0;
    }
    if findings
        .iter()
        .any(|f| f.rule_id == "PROVENANCE-PUBLISHER-CHANGE-001")
    {
        return 0;
    }
    let previous_deps: Option<BTreeSet<String>> = meta
        .get("previous_dependencies")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().map(|k| k.to_ascii_lowercase()).collect());
    let gained_dependency = match &previous_deps {
        Some(prev) => artifact
            .dependencies
            .iter()
            .any(|d| !prev.contains(&d.name.to_ascii_lowercase())),
        None => !artifact.dependencies.is_empty(),
    };
    let mut lowered = 0;
    for f in findings.iter_mut() {
        if !is_strong(f) || !is_placeholder_shape(f) {
            continue;
        }
        if f.rule_id == "MANIFEST-NPM-PHANTOM-DEP-001" && gained_dependency {
            continue;
        }
        f.confidence = Confidence::Low;
        f.description.push_str(&if old_enough && history_ok {
            format!(
                " [provenance: the name has been on the registry for more than {} days with {} or more releases; an empty shell under an established name is a deprecated stub or a meta-package, not a fresh placeholder]",
                ESTABLISHED_NAME_MIN_AGE_DAYS, ESTABLISHED_MIN_VERSIONS
            )
        } else if long_standing_name {
            format!(
                " [provenance: the name has been on the registry for more than {} days; an empty shell under a name that old is a deprecated stub or a marker package, not a fresh placeholder]",
                LONG_STANDING_NAME_MIN_AGE_DAYS
            )
        } else {
            " [provenance: this exact release is live and un-yanked on the public registry more than 60 days after first publish; an empty shell that has stood on the registry without takedown is an inactive stub or marker package, not an active squat]".to_string()
        });
        lowered += 1;
    }
    lowered
}

/// Lower non-credential, non-hook capability/obfuscation heuristics on a local archive when the
/// public registry confirms this exact release has stood live and un-yanked for >= 365 days AND
/// the archive SHA-256 matches the registry's published release digest.
pub fn deescalate_verified_year_old_release(
    artifact: &ExtractedArtifact,
    findings: &mut [Finding],
    now: DateTime<Utc>,
) -> usize {
    let meta = &artifact.metadata;
    if meta.get("registry_verified_live").and_then(|v| v.as_bool()) != Some(true)
        || artifact.archive_sha256.is_empty()
    {
        return 0;
    }
    let archive_sha = artifact.archive_sha256.as_str();
    let sha_matches = meta
        .get("registry_release_sha256s")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .any(|s| s.eq_ignore_ascii_case(archive_sha))
        });
    if !sha_matches {
        return 0;
    }
    let year_old = parse_ts(meta.get("published_at"))
        .is_some_and(|pub_at| now.signed_duration_since(pub_at) >= Duration::days(365));
    if !year_old {
        return 0;
    }
    if findings
        .iter()
        .any(|f| f.rule_id == "PROVENANCE-PUBLISHER-CHANGE-001")
    {
        return 0;
    }
    let mut lowered = 0;
    for f in findings.iter_mut() {
        if !is_strong(f) || antibluff_core::is_hard_invariant(f) {
            continue;
        }
        if !matches!(
            evidence_class(f),
            EvidenceClass::BinaryCapability
                | EvidenceClass::ManifestAnomaly
                | EvidenceClass::CodeExecution
                | EvidenceClass::Obfuscation
        ) {
            continue;
        }
        f.confidence = Confidence::Low;
        f.description.push_str(
            " [provenance: this exact archive (SHA-256 verified against the public registry) has stood live and un-yanked on the registry for more than 365 days; treated as long-standing release behaviour]",
        );
        lowered += 1;
    }
    lowered
}
