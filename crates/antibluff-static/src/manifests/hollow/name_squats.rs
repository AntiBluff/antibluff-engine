//! Package-name typosquat, suffix-squat, and PyPI top-level namespace hijacking checks.

use super::super::{
    detect_suffix_squat_of_known_package, detect_typosquat_or_primitive_mimicry,
    ManifestAnalysisOutput,
};
use super::npm_entrypoints::npm_has_library_js;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use std::fs;

const PROTECTED_PYPI_NAMESPACES: &[&str] = &[
    "web3",
    "eth_account",
    "eth_keys",
    "eth_utils",
    "requests",
    "urllib3",
    "cryptography",
    "boto3",
    "botocore",
    "openai",
    "anthropic",
    "torch",
    "tensorflow",
    "django",
    "flask",
    "fastapi",
    "pydantic",
    "aiohttp",
    "httpx",
];

pub(super) fn inspect_name_squats_and_pypi_ns(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    // 1-edit-distance typosquat of a canonical popular library
    if let Some(target_pkg) = detect_typosquat_or_primitive_mimicry(&artifact.resolved_name) {
        out.findings.push(Finding {
            rule_id: "MANIFEST-IDENTITY-MISMATCH-001".to_string(),
            title: format!(
                "Package Name Is a 1-Edit-Distance Typosquat of '{target_pkg}' ('{}')",
                artifact.resolved_name
            ),
            description: format!(
                "Package name '{}' is within 1 Damerau-Levenshtein edit of canonical package/primitive '{target_pkg}', a primary indicator of typosquatting.",
                artifact.resolved_name
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::ManifestAudit,
            file_path: None,
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(format!(
                "package='{}' vs canonical='{target_pkg}' (edit_distance=1)",
                artifact.resolved_name
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(format!(
                "Verify whether you intended to install official package '{target_pkg}' instead of '{}'.",
                artifact.resolved_name
            )),
        });
    }

    // Suffix-squatting of a known popular package with no library code shipped
    if let Some((base_pkg, suffix)) = detect_suffix_squat_of_known_package(&artifact.resolved_name)
    {
        if !npm_has_library_js(non_meta_files) {
            out.findings.push(Finding {
                rule_id: "MANIFEST-IDENTITY-MISMATCH-001".to_string(),
                title: format!(
                    "Suffix-Squat of Popular Package '{base_pkg}' ('{}' + '{suffix}')",
                    artifact.resolved_name
                ),
                description: format!(
                    "Package name '{}' is the popular package '{base_pkg}' plus a short trailing token '{suffix}', and this release ships no library code of its own. Riding an established name with a version-like or platform-like suffix and an empty shell is the dependency-confusion / clickjacking shape of a staged or squatting package.",
                    artifact.resolved_name
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::ManifestAudit,
                file_path: None,
                file_kind: None,
                start_line: None,
                end_line: None,
                evidence_snippet: Some(format!(
                    "package='{}' = popular '{base_pkg}' + suffix '{suffix}' (no library code shipped)",
                    artifact.resolved_name
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(format!(
                    "Verify whether you intended to install '{base_pkg}' rather than the suffix-mimicking '{}'.",
                    artifact.resolved_name
                )),
            });
        }
    }

    // PyPI Top-Level Module Namespace Shadowing / Hijacking
    let has_wheel_in_artifact = artifact
        .files
        .iter()
        .any(|f| f.relative_path.starts_with("wheel/"));
    let Some(top_txt_file) = non_meta_files.iter().find(|f| {
        f.relative_path.ends_with("top_level.txt")
            && !(has_wheel_in_artifact && f.relative_path.starts_with("sdist/"))
    }) else {
        return;
    };
    let Ok(top_raw) = fs::read_to_string(&top_txt_file.absolute_path) else {
        return;
    };
    let pkg_norm = artifact
        .resolved_name
        .to_ascii_lowercase()
        .replace(['-', '.'], "_");
    for line in top_raw.lines() {
        let top_ns = line.trim().to_ascii_lowercase();
        if top_ns.is_empty() {
            continue;
        }
        if PROTECTED_PYPI_NAMESPACES.contains(&top_ns.as_str())
            && top_ns != pkg_norm
            && !(top_ns == "tensorflow" && pkg_norm.starts_with("tensorflow_"))
            && !top_ns.contains(&pkg_norm)
        {
            out.findings.push(Finding {
                rule_id: "MANIFEST-IDENTITY-MISMATCH-001".to_string(),
                title: format!(
                    "PyPI Top-Level Module Namespace Hijacking ('{}' installs into '{top_ns}/')",
                    artifact.resolved_name
                ),
                description: format!(
                    "Package '{}' declares top-level module namespace `{top_ns}` in `{}` to overwrite or shadow official package `{top_ns}` inside `site-packages`.",
                    artifact.resolved_name, top_txt_file.relative_path
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(top_txt_file.relative_path.clone()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(1),
                evidence_snippet: Some(format!(
                    "Package '{}' -> top_level.txt='{top_ns}'",
                    artifact.resolved_name
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string(), "CWE-829".to_string()],
                remediation: Some(format!(
                    "Uninstall '{}' immediately and reinstall official '{top_ns}' to restore overwritten files in `site-packages`.",
                    artifact.resolved_name
                )),
            });
            break;
        }
    }
}
