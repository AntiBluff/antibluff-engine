//! Registry history reputation note for project context.

use antibluff_core::ExtractedArtifact;
use serde_json::Value;

/// One factual line about the package's registry history, for the audit's package context:
/// how long the name had existed when this release shipped, how many versions it has, how
/// many maintainers. Absent metadata (local paths, manifests-only) yields `None` and the
/// summary stays byte-identical to what it was.
pub(crate) fn registry_reputation_note(artifact: &ExtractedArtifact) -> Option<String> {
    let meta = &artifact.metadata;
    let parse_ts = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc))
    };
    let first = parse_ts(meta.get("first_published_at"));
    let reference = parse_ts(meta.get("published_at"));
    let versions = meta.get("version_count").and_then(Value::as_u64);
    // npm records a maintainers list; PyPI records the author string. One or the other.
    let maintainers = meta
        .get("maintainers")
        .and_then(Value::as_array)
        .map(Vec::len)
        .or_else(|| meta.get("author").and_then(Value::as_str).map(|_| 1usize));
    let age_days = match (first, reference) {
        (Some(first), Some(reference)) => {
            let days = reference.signed_duration_since(first).num_days();
            if days < 0 {
                return None; // corrupt metadata (version predates package creation)
            }
            Some(days)
        }
        // No version timestamp: a live scan's age is measured to now, same as the provenance
        // rule's fallback.
        (Some(first), None) => Some(
            chrono::Utc::now()
                .signed_duration_since(first)
                .num_days()
                .max(0),
        ),
        _ => None,
    };
    if age_days.is_none() && versions.is_none() {
        return None;
    }
    let age_days = age_days.unwrap_or_default();
    let versions = versions.unwrap_or_default();
    let maintainers = maintainers.unwrap_or(0);
    if age_days <= 7 && versions <= 5 {
        Some(format!(
            "[registry: this release shipped within the first week of the package name's existence; {versions} version(s) published; {maintainers} maintainer(s)]"
        ))
    } else {
        Some(format!(
            "[registry: package name first published {age_days} days before this release; {versions} versions published; {maintainers} maintainer(s)]"
        ))
    }
}
