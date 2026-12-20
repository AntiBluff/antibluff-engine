//! Path normalization, finding keying, and strength predicates for release diffs.

use antibluff_core::{Confidence, Finding, Severity};
use std::sync::OnceLock;

/// Paths that change on every release and never carry behaviour: ignore them in the diff.
pub(in crate::provenance) fn is_release_noise_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains(".dist-info/")
        || lower.contains(".egg-info/")
        || matches!(
            fname,
            "pkg-info"
                | "metadata"
                | "record"
                | "changelog.md"
                | "changes.md"
                | "history.md"
                | "package.json"
                | "package-lock.json"
        )
}

/// Strip the leading archive root (`package/`, `wheel/`, `sdist/<name>-<ver>/`) so paths are
/// comparable across two different versions.
pub(in crate::provenance) fn normalize_rel_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    let mut parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    if parts
        .first()
        .is_some_and(|r| matches!(*r, "package" | "wheel" | "sdist" | "dist"))
    {
        parts.remove(0);
        if p.starts_with("sdist/") && parts.len() > 1 && parts[0].contains('-') {
            parts.remove(0);
        }
    }
    let joined = parts.join("/");
    strip_bundler_content_hash(&strip_metadata_dir_version(&joined))
}

/// `foo-1.2.3.dist-info/METADATA` and `foo-1.2.4.dist-info/METADATA` are the same file of two
/// releases: drop the version from the metadata directory name.
pub(super) fn strip_metadata_dir_version(path: &str) -> String {
    static VERSIONED: OnceLock<regex::Regex> = OnceLock::new();
    let re = VERSIONED.get_or_init(|| {
        regex::Regex::new(r"-[^/-]+(\.(?:dist-info|egg-info|data))(/|$)").expect("valid regex")
    });
    re.replace(path, "$1$2").into_owned()
}

/// `Index-CNcbDSJ8.js` and `Index-5JkH6kJi.js` are the same bundler chunk rebuilt; compare them
/// by stem so a frontend rebuild does not look like hundreds of added/removed files.
pub(super) fn strip_bundler_content_hash(path: &str) -> String {
    static HASHED: OnceLock<regex::Regex> = OnceLock::new();
    let re = HASHED.get_or_init(|| {
        regex::Regex::new(
            r"[-.][A-Za-z0-9_-]{8}(\.(?:js|mjs|cjs|css|wasm|woff2?|svg|png)(?:\.map)?)$",
        )
        .expect("valid regex")
    });
    re.replace(path, "$1").into_owned()
}

pub(in crate::provenance) fn finding_key(f: &Finding) -> (String, String, String) {
    (
        f.rule_id.clone(),
        f.title.clone(),
        f.file_path
            .as_deref()
            .map(normalize_rel_path)
            .unwrap_or_default(),
    )
}

pub(in crate::provenance) fn is_strong(f: &Finding) -> bool {
    f.severity >= Severity::High && f.confidence >= Confidence::Medium
}

pub(super) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether downloading and diffing the previous release can change this report.
///
/// [`super::analyze_release_diff`] only emits a finding or downgrades confidence when a strong
/// finding (severity >= High, confidence >= Medium) is present.
pub fn release_diff_can_change_report(findings: &[Finding]) -> bool {
    findings.iter().any(is_strong)
}
