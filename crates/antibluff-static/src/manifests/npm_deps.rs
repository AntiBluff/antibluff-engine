//! npm dependency analysis: install anomalies and release-vs-previous dependency diffs.

mod anomalies;
mod report;

pub use anomalies::npm_install_anomalies;
pub use report::analyze_npm_install_anomalies;

use super::*;
use antibluff_core::ExtractedArtifact;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

/// Whether one of the words of a package name (`@scope/eslint-plugin-x` is `scope`, `eslint`,
/// `plugin`, `x`) is `token`.
pub(super) fn package_name_has_token(name: &str, token: &str) -> bool {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == token)
}

/// Family key of a dependency name: the npm scope (`@graphql-tools/merge` -> `@graphql-tools`),
/// or an unscoped `*-util` / `*-utils` prefix (`unist-util-remove-position` -> `unist-util`).
/// `None` when the name has no such family.
pub(super) fn dependency_family_key(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('@') {
        let scope = rest.split('/').next().unwrap_or("");
        if !scope.is_empty() {
            return Some(format!("@{scope}"));
        }
        return None;
    }
    for marker in ["-utils-", "-util-", "-utils", "-util"] {
        if let Some(i) = lower.find(marker) {
            let end = if marker.ends_with('-') {
                i + marker.len() - 1
            } else {
                i + marker.len()
            };
            return Some(lower[..end].to_string());
        }
    }
    None
}

/// Whether `dep_name` belongs to the same family as a dependency the package already uses.
/// A new `@lezer/*` next to an existing `@lezer/*`, or a new `unist-util-*` next to a
/// referenced `unist-util-*`, is a peer of that family — the shape of a version bump, not
/// of an injected payload. Account-takeover injections add an unrelated name, not another
/// member of a family the package already depends on.
pub(super) fn family_peer_of_existing(
    dep_name: &str,
    declared: &[&str],
    prev_names: &BTreeSet<String>,
    ctx: &DepReferenceContext<'_>,
) -> bool {
    let Some(family) = dependency_family_key(dep_name) else {
        return false;
    };
    let same_family =
        |other: &str| other != dep_name && dependency_family_key(other).as_deref() == Some(&family);
    if prev_names.iter().any(|o| same_family(o)) {
        return true;
    }
    declared
        .iter()
        .any(|&other| same_family(other) && ctx.is_referenced_or_exempt(other))
}

/// Whether a dependency spec makes the package manager fetch code from a git repository or a
/// URL instead of the registry.
pub(super) fn is_remote_dependency_spec(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    ["git", "http:", "https:", "github:", "gitlab:", "bitbucket:"]
        .iter()
        .any(|p| lower.starts_with(p))
        // "owner/repo" or "owner/repo#ref" is npm's shorthand for a GitHub repository.
        || (spec.matches('/').count() == 1
            && !spec.starts_with('@')
            && !spec.starts_with('.')
            && !lower.starts_with("npm:")
            && !lower.starts_with("file:")
            && !lower.starts_with("link:")
            && !lower.starts_with("workspace:"))
}

/// Runtime and optional dependencies (name to spec) of the release before this one, with that
/// release's version: from registry metadata, or from the `package_info-*.json` registry
/// document some archives carry. `None` when no earlier release is known.
pub(super) fn previous_release_dependencies(
    artifact: &ExtractedArtifact,
    current_version: &str,
) -> Option<(String, BTreeMap<String, String>)> {
    let collect = |sections: [Option<&Value>; 2]| -> BTreeMap<String, String> {
        sections
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(|o| o.iter())
            .map(|(name, spec)| (name.clone(), spec.as_str().unwrap_or_default().to_string()))
            .collect()
    };
    if let Some(previous) = artifact
        .metadata
        .get("previous_version")
        .and_then(Value::as_str)
    {
        return Some((
            previous.to_string(),
            collect([
                artifact.metadata.get("previous_dependencies"),
                artifact.metadata.get("previous_optional_dependencies"),
            ]),
        ));
    }
    let info = artifact.files.iter().find(|f| {
        f.relative_path.contains("package_info-") && f.relative_path.ends_with(".json")
    })?;
    let doc: Value = serde_json::from_str(&fs::read_to_string(&info.absolute_path).ok()?).ok()?;
    let versions = doc.get("versions")?.as_object()?;
    let previous = select_previous_version(versions.keys(), current_version)?;
    let release = versions.get(previous)?;
    Some((
        previous.clone(),
        collect([
            release.get("dependencies"),
            release.get("optionalDependencies"),
        ]),
    ))
}
