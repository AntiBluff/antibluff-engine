use crate::types::PackageQueryTarget;
use antibluff_core::{Ecosystem, ExtractedArtifact, FileKind, FileRole};
use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::sync::OnceLock;

/// How many range dependencies of one package are looked up.
pub(crate) const MAX_RANGE_DEPENDENCIES: usize = 400;

/// Runtime dependencies from a registry that are declared without one concrete version.
/// A development dependency is not installed with the package.
#[must_use]
pub(crate) fn range_dependencies(artifact: &ExtractedArtifact) -> Vec<(String, &'static str)> {
    artifact
        .dependencies
        .iter()
        .filter(|dep| !dep.is_dev && !dep.name.is_empty())
        .filter(|dep| !is_concrete_version(&dep.version_req))
        .filter(|dep| {
            let spec = dep.version_req.as_str();
            // Not from the registry: the name says nothing about what is installed.
            !(spec.contains("://")
                || spec.starts_with("git+")
                || spec.starts_with("file:")
                || spec.starts_with("link:")
                || spec.starts_with("workspace:")
                || spec.starts_with("npm:")
                || spec.starts_with("github:")
                || spec.contains('/'))
        })
        .filter_map(|dep| Some((dep.name.clone(), dep.ecosystem.osv_name()?)))
        .collect()
}

/// Collect all package coordinate targets from an `ExtractedArtifact`.
#[must_use]
pub fn collect_query_targets(artifact: &ExtractedArtifact) -> Vec<PackageQueryTarget> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    // 1. Primary package query if OSV covers the ecosystem (npm, PyPI, Insomnia plugins which
    //    are npm packages). Obsidian, Oh My Zsh and Figma plugins have no OSV ecosystem; their
    //    bundled JS libraries are still fingerprinted in step 3.
    if let Some(eco_str) = artifact.target.ecosystem.osv_name() {
        if !artifact.resolved_version.is_empty()
            && artifact.resolved_version != "unknown"
            && artifact.resolved_version != "local"
        {
            let key = format!(
                "{}:{}:{}",
                eco_str, artifact.resolved_name, artifact.resolved_version
            );
            if seen.insert(key) {
                targets.push(PackageQueryTarget {
                    pkg_name: artifact.resolved_name.clone(),
                    version: artifact.resolved_version.clone(),
                    osv_ecosystem: eco_str.to_string(),
                    origin_file: None,
                    is_direct: true,
                    cross_ecosystem_probe: false,
                });
            }
        }
    }

    // 2. Declared dependencies from package.json / requirements.txt / METADATA
    for dep in &artifact.dependencies {
        if let Some(eco_str) = dep.ecosystem.osv_name() {
            if is_concrete_version(&dep.version_req) {
                let key = format!("{}:{}:{}", eco_str, dep.name, dep.version_req);
                if seen.insert(key) {
                    targets.push(PackageQueryTarget {
                        pkg_name: dep.name.clone(),
                        version: dep.version_req.clone(),
                        osv_ecosystem: eco_str.to_string(),
                        origin_file: Some("manifest/dependencies".to_string()),
                        is_direct: false,
                        cross_ecosystem_probe: false,
                    });
                }
            }
        }
    }

    // 3. Fingerprint bundled JS libraries inside Browser Extensions or npm bundles
    for embedded in fingerprint_embedded_js_libraries(artifact) {
        let key = format!(
            "{}:{}:{}",
            embedded.osv_ecosystem, embedded.pkg_name, embedded.version
        );
        if seen.insert(key) {
            targets.push(embedded);
        }
    }

    // 4. Homebrew formula upstream version check
    if artifact.target.ecosystem == Ecosystem::Homebrew
        && !artifact.resolved_version.is_empty()
        && artifact.resolved_version != "stable"
    {
        for candidate_eco in &["OSS-Fuzz", "PyPI", "crates.io", "Go", "npm"] {
            let key = format!(
                "{}:{}:{}",
                candidate_eco, artifact.resolved_name, artifact.resolved_version
            );
            if seen.insert(key) {
                targets.push(PackageQueryTarget {
                    pkg_name: artifact.resolved_name.clone(),
                    version: artifact.resolved_version.clone(),
                    osv_ecosystem: (*candidate_eco).to_string(),
                    origin_file: Some(format!("formula/{}.rb", artifact.resolved_name)),
                    // A Homebrew formula does not live in any of these ecosystems; this is a
                    // name-collision probe for upstream CVEs only, never a malicious-package check.
                    is_direct: false,
                    cross_ecosystem_probe: true,
                });
            }
        }
    }

    targets
}

#[must_use]
pub fn is_concrete_version(ver: &str) -> bool {
    !ver.is_empty()
        && ver != "*"
        && ver != "latest"
        && !ver.contains("||")
        && !ver.contains(' ')
        && !ver.starts_with("git+")
        && !ver.starts_with("http")
        && !ver.starts_with("file:")
        && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn js_filename_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(jquery|lodash|underscore|moment|handlebars|mustache|marked|dompurify|axios|crypto-js)[-._v]+(\d+\.\d+\.\d+)")
            .ok()
    })
    .as_ref()
}

fn js_banner_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            ("jquery", r"(?i)jQuery\s+v?(\d+\.\d+\.\d+)"),
            ("lodash", r"(?i)@license\s+Lodash\s+(\d+\.\d+\.\d+)"),
            ("handlebars", r"(?i)handlebars\s+v(\d+\.\d+\.\d+)"),
            ("dompurify", r"(?i)DOMPurify\s+(\d+\.\d+\.\d+)"),
        ]
        .into_iter()
        .filter_map(|(pkg, pattern)| Some((pkg, Regex::new(pattern).ok()?)))
        .collect()
    })
}

/// Detect bundled third-party JS libraries (e.g., jQuery, Lodash, Moment, CryptoJS, Purify)
/// inside browser extensions or web bundles via filename and header banner inspection.
fn fingerprint_embedded_js_libraries(artifact: &ExtractedArtifact) -> Vec<PackageQueryTarget> {
    let mut results = Vec::new();
    let filename_re = js_filename_regex();
    let banner_patterns = js_banner_patterns();

    for file in &artifact.files {
        if file.kind != FileKind::JavaScript {
            continue;
        }
        if matches!(
            file.role(true),
            FileRole::DocumentationOrExample | FileRole::TestOrFixture
        ) {
            continue;
        }
        if let Some(caps) = filename_re.and_then(|re| re.captures(&file.relative_path)) {
            results.push(PackageQueryTarget {
                pkg_name: caps[1].to_ascii_lowercase(),
                version: caps[2].to_string(),
                osv_ecosystem: "npm".to_string(),
                origin_file: Some(file.relative_path.clone()),
                is_direct: false,
                cross_ecosystem_probe: false,
            });
            continue;
        }

        // Check first 2 KB of JS file for library version banners
        if let Ok(bytes) = fs::read(&file.absolute_path) {
            let head = String::from_utf8_lossy(&bytes[..bytes.len().min(2048)]);
            for (pkg, re) in banner_patterns {
                if let Some(caps) = re.captures(&head) {
                    results.push(PackageQueryTarget {
                        pkg_name: (*pkg).to_string(),
                        version: caps[1].to_string(),
                        osv_ecosystem: "npm".to_string(),
                        origin_file: Some(file.relative_path.clone()),
                        is_direct: false,
                        cross_ecosystem_probe: false,
                    });
                }
            }
        }
    }

    results
}
