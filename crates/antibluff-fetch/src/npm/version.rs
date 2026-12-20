use antibluff_core::TargetSpec;
use anyhow::{Context, Result};
use serde_json::Value;

/// Pick the published version to scan for a requested version string.
///
/// Inventory specs come from `package.json` declarations as often as from installed copies, so
/// the "version" is frequently a range (`2`, `16.x`, `^1.2`, `>=1 <3`) or a dist-tag. An exact
/// published version wins; otherwise the highest release satisfying the range is chosen, which
/// is what a fresh `npm install` of that manifest would fetch.
pub(super) fn resolve_npm_version(
    doc: &Value,
    pkg_name: &str,
    requested: Option<&str>,
) -> Result<String> {
    let versions = doc
        .get("versions")
        .and_then(Value::as_object)
        .with_context(|| format!("npm metadata for '{}' has no versions", pkg_name))?;
    let dist_tag = |tag: &str| -> Option<String> {
        doc.get("dist-tags")
            .and_then(|dt| dt.get(tag))
            .and_then(Value::as_str)
            .map(str::to_string)
    };

    let Some(requested) = requested.map(str::trim).filter(|r| !r.is_empty()) else {
        return dist_tag("latest").context("npm package metadata missing dist-tags.latest");
    };
    if versions.contains_key(requested) {
        return Ok(requested.to_string());
    }
    if let Some(tagged) = dist_tag(requested) {
        return Ok(tagged);
    }
    // A complete `x.y.z[-pre]` that is not published is an unpublished/private release, not a
    // range to widen.
    if semver::Version::parse(requested).is_ok() {
        anyhow::bail!(
            "Version '{}' not found in npm registry for '{}'",
            requested,
            pkg_name
        );
    }

    let Some(reqs) = parse_npm_range(requested) else {
        anyhow::bail!(
            "Version '{}' not found in npm registry for '{}'",
            requested,
            pkg_name
        );
    };
    let mut best: Option<semver::Version> = None;
    for key in versions.keys() {
        let Ok(candidate) = semver::Version::parse(key) else {
            continue;
        };
        if !reqs.iter().any(|req| req.matches(&candidate)) {
            continue;
        }
        if best.as_ref().is_none_or(|b| candidate > *b) {
            best = Some(candidate);
        }
    }
    best.map(|v| v.to_string()).with_context(|| {
        format!(
            "No published version of '{}' satisfies '{}' in the npm registry",
            pkg_name, requested
        )
    })
}

/// Translate an npm range into `semver` requirements; alternatives joined by `||` become
/// separate entries. Returns `None` for syntax the translation does not cover (hyphen ranges).
fn parse_npm_range(raw: &str) -> Option<Vec<semver::VersionReq>> {
    let mut out = Vec::new();
    for alternative in raw.split("||") {
        let alternative = alternative.trim();
        if alternative.is_empty() || alternative.contains(" - ") {
            return None;
        }
        let normalised = alternative
            .split_whitespace()
            .map(|part| part.replace(['x', 'X'], "*"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push(semver::VersionReq::parse(&normalised).ok()?);
    }
    (!out.is_empty()).then_some(out)
}

pub(super) fn normalize_npm_target(target: &TargetSpec) -> (String, Option<String>) {
    if let Some(url) = &target.source_url {
        if let Ok(parsed) = url::Url::parse(url) {
            let segments: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.collect())
                .unwrap_or_default();
            // e.g. https://www.npmjs.com/package/lodash or /package/@scope/pkg/v/1.0.0
            if let Some(pkg_idx) = segments.iter().position(|&s| s == "package") {
                let rem = &segments[pkg_idx + 1..];
                if let Some((&first, rest)) = rem.split_first() {
                    if first.starts_with('@') && !rest.is_empty() {
                        let name = format!("{}/{}", first, rest[0]);
                        let ver = (rest.len() >= 3 && rest[1] == "v").then(|| rest[2].to_string());
                        return (name, ver);
                    }
                    let ver = (rest.len() >= 2 && rest[0] == "v").then(|| rest[1].to_string());
                    return (first.to_string(), ver);
                }
            }
        }
    }
    (target.name.clone(), target.version.clone())
}
