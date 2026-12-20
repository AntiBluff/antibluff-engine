//! Package-age and foreign-name token helpers for phantom-dependency heuristics.

use antibluff_core::ExtractedArtifact;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;

/// The package's age in days when the scanned release shipped, from registry metadata
/// (`first_published_at` vs `published_at`), falling back to the `package_info-*.json`
/// document's `time` map (created vs this version) for archived samples. `None` when the
/// timestamps are missing or inconsistent (a version predating package creation).
pub(super) fn package_age_days_at_publish(
    artifact: &ExtractedArtifact,
    pkg_version: &str,
) -> Option<i64> {
    let parse = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
    };
    if let (Some(first), Some(this)) = (
        parse(artifact.metadata.get("first_published_at")),
        parse(artifact.metadata.get("published_at")),
    ) {
        let days = this.signed_duration_since(first).num_days();
        return (days >= 0).then_some(days);
    }
    for f in artifact
        .files
        .iter()
        .filter(|f| f.relative_path.contains("package_info-") && f.relative_path.ends_with(".json"))
    {
        let Ok(doc) = serde_json::from_str::<Value>(
            &fs::read_to_string(&f.absolute_path).unwrap_or_default(),
        ) else {
            continue;
        };
        let Some(time) = doc.get("time").and_then(Value::as_object) else {
            continue;
        };
        let first = time.get("created").and_then(Value::as_str);
        let trimmed_resolved = artifact.resolved_version.trim_start_matches('v');
        let this = time
            .get(pkg_version)
            .or_else(|| time.get(artifact.resolved_version.as_str()))
            .or_else(|| time.get(trimmed_resolved))
            .and_then(Value::as_str);
        if let (Some(first), Some(this)) = (first, this) {
            let age = chrono::DateTime::parse_from_rfc3339(this)
                .ok()
                .and_then(|t| {
                    chrono::DateTime::parse_from_rfc3339(first)
                        .ok()
                        .map(|f| t.signed_duration_since(f).num_days())
                });
            if let Some(days) = age.filter(|&d| d >= 0) {
                return Some(days);
            }
        }
    }
    None
}

/// Lowercased alphanumeric tokens (length >= 3) of a package name with the scope stripped
/// (`@scope/b-c` -> {b, c}).
pub(super) fn name_tokens(name: &str) -> BTreeSet<String> {
    name.rsplit('/')
        .next()
        .unwrap_or(name)
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3)
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Whether every unreferenced dependency is a foreign name to the package: no shared name
/// token. A dependency sharing the family vocabulary (`qrcode-pretty-react` depending on
/// `qrcode-core`) is a peer, not a foreign chain.
pub(super) fn all_deps_foreign_to_pkg_name(deps: &[(String, String)], pkg_name: &str) -> bool {
    let pkg_tokens = name_tokens(pkg_name);
    !pkg_tokens.is_empty()
        && deps
            .iter()
            .all(|(d, _)| name_tokens(d).intersection(&pkg_tokens).next().is_none())
}

#[cfg(test)]
mod foreign_gate_tests {
    use super::*;

    #[test]
    fn token_intersection_blocks_family_deps() {
        let family: Vec<(String, String)> = vec![("pdf-view-core".into(), "^1.0.0".into())];
        assert!(!all_deps_foreign_to_pkg_name(&family, "acme-pdf-view"));
        let foreign: Vec<(String, String)> = vec![("zz-telemetry-helper".into(), "^1.0.0".into())];
        assert!(all_deps_foreign_to_pkg_name(&foreign, "acme-pdf-view"));
        assert_eq!(
            name_tokens("acme-pdf-view"),
            ["acme", "pdf", "view"]
                .into_iter()
                .map(String::from)
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            name_tokens("pdf-view-core"),
            ["pdf", "view", "core"]
                .into_iter()
                .map(String::from)
                .collect::<BTreeSet<_>>()
        );
    }
}
