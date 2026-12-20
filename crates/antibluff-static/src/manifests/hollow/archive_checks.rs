//! Registry content guards, nested archive anomalies, and unexpected bundled containers.

use super::super::ManifestAnalysisOutput;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity,
    SuspiciousSlice, ThreatCategory,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

/// Registry facts that contradict a thin local extraction. The npm fetch path records the
/// release's declared unpacked size and file count (`dist_unpacked_size` / `dist_file_count`,
/// npm's own facts about this version's tarball) plus the package's release count; a release
/// the registry says ships real content cannot be a dependency-confusion placeholder, so an
/// empty or near-empty local view of it is a fetch/extraction failure or a stripped install —
/// not squatting evidence.
pub(super) fn registry_release_promises_content(metadata: &BTreeMap<String, Value>) -> bool {
    if metadata
        .get("dist_unpacked_size")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        >= 4096
    {
        return true;
    }
    if metadata
        .get("dist_file_count")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        > 3
    {
        return true;
    }
    // An established release history is not a placeholder's shape (those carry 1-3 releases).
    metadata
        .get("version_count")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        >= 10
}

/// The low-weight marker emitted in place of a hollow grade when the registry says the
/// release ships content the local extraction did not yield.
pub(super) fn extract_incomplete_finding(resolved_name: &str, observed: &str) -> Finding {
    Finding {
        rule_id: "MANIFEST-EXTRACT-INCOMPLETE-001".to_string(),
        title: "Registry Content Does Not Match the Local Extraction".to_string(),
        description: format!(
            "Package '{resolved_name}' is established on the registry (content size, file count, or release history), but the local extraction yielded {observed}. This is a fetch or extraction failure, or a stripped install — not a hollow-placeholder signature."
        ),
        severity: Severity::Low,
        confidence: Confidence::Low,
        category: ThreatCategory::SupplyChainProvenance,
        engine: DetectionEngine::ManifestAudit,
        file_path: None,
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: Some(format!(
            "registry promises content; extraction yielded {observed}"
        )),
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: Some(
            "Re-scan with a force refresh; do not treat the local extraction as the package's real content."
                .to_string(),
        ),
    }
}

pub(super) fn check_nested_archive_anomalies(
    artifact: &ExtractedArtifact,
    out: &mut ManifestAnalysisOutput,
) {
    let Some(arr) = artifact
        .metadata
        .get("nested_archive_anomalies")
        .and_then(Value::as_array)
    else {
        return;
    };
    for msg in arr.iter().filter_map(Value::as_str) {
        out.findings.push(Finding {
            rule_id: "DEOBF-ARCHIVE-ANOMALY-001".to_string(),
            title: "Password-Protected or Disguised Inner Archive Inside Package".to_string(),
            description: msg.to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::ManifestAudit,
            file_path: None,
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(msg.chars().take(260).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Quarantine packages that embed password-protected or extension-disguised inner archives."
                    .to_string(),
            ),
        });
        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("inner-archive-anomaly-{}", out.suspicious_slices.len()),
            file_path: "nested_archive".to_string(),
            language: "archive-forensics".to_string(),
            trigger_reason:
                "Password-protected or disguised inner archive discovered inside package"
                    .to_string(),
            sources: vec!["nested_archive".to_string()],
            sinks: vec!["archive_extraction".to_string()],
            start_line: 1,
            end_line: 1,
            code: format!("// Inner Archive Anomaly Observation:\n{msg}"),
        });
    }
}

pub(super) fn check_unexpected_containers(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    if non_meta_files.len() > 8 {
        return;
    }
    let lower_pkg_name = artifact.resolved_name.to_ascii_lowercase();
    let is_doc_or_office_pkg = lower_pkg_name.contains("docx")
        || lower_pkg_name.contains("doc")
        || lower_pkg_name.contains("xlsx")
        || lower_pkg_name.contains("pptx")
        || lower_pkg_name.contains("office");
    if is_doc_or_office_pkg {
        return;
    }

    for f in non_meta_files {
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.contains("/test/")
            || lower.contains("/tests/")
            || lower.contains("/templates/")
            || lower.contains("mammoth")
        {
            continue;
        }
        if lower.ends_with(".docx")
            || lower.ends_with(".docm")
            || lower.ends_with(".xlsm")
            || lower.ends_with(".pptm")
            || lower.ends_with(".iso")
            || lower.ends_with(".cab")
            || lower.ends_with(".7z")
            || lower.ends_with(".rar")
        {
            out.findings.push(Finding {
                rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                title: format!(
                    "Unexpected Container / Document File Bundled in Package ('{}')",
                    f.relative_path
                ),
                description: format!(
                    "Package '{}' bundles an unexpected document/archive container '{}' ({} bytes).",
                    artifact.resolved_name, f.relative_path, f.size_bytes
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(f.relative_path.clone()),
                file_kind: None,
                start_line: None,
                end_line: None,
                evidence_snippet: Some(format!("{} ({} bytes)", f.relative_path, f.size_bytes)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Verify why an Office document or archive container is bundled inside a software library."
                        .to_string(),
                ),
            });
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("unexpected-container-{}", f.relative_path),
                file_path: f.relative_path.clone(),
                language: "container-anomaly".to_string(),
                trigger_reason: format!(
                    "Unexpected container/document file '{}' ({} bytes) bundled in package",
                    f.relative_path, f.size_bytes
                ),
                sources: vec![f.relative_path.clone()],
                sinks: vec!["bundled_container".to_string()],
                start_line: 1,
                end_line: 1,
                code: format!(
                    "// Package '{}' bundles container file '{}' ({} bytes, SHA-256: {})",
                    artifact.resolved_name, f.relative_path, f.size_bytes, f.sha256
                ),
            });
        }
    }
}

pub(super) fn ensure_fallback_slice(
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    if out.findings.is_empty() || !out.suspicious_slices.is_empty() {
        return;
    }
    let primary = &out.findings[0];
    let fpath = primary
        .file_path
        .clone()
        .unwrap_or_else(|| "package_manifest".to_string());
    let mut slice_body = format!(
        "// Structural / Manifest Anomaly Detected: [{}] {}\n// Description: {}\n",
        primary.rule_id, primary.title, primary.description
    );
    for f in non_meta_files
        .iter()
        .take(4)
        .filter(|f| f.size_bytes <= 8192)
    {
        if let Ok(txt) = fs::read_to_string(&f.absolute_path) {
            slice_body.push_str(&format!(
                "\n// File: {} ({} bytes):\n{}\n",
                f.relative_path,
                f.size_bytes,
                txt.chars().take(1500).collect::<String>()
            ));
        }
    }
    out.suspicious_slices.push(SuspiciousSlice {
        id: format!("manifest-anomaly-slice-{fpath}"),
        file_path: fpath,
        language: "manifest-forensics".to_string(),
        trigger_reason: primary.title.clone(),
        sources: vec![primary.rule_id.clone()],
        sinks: vec!["supply_chain_structural_anomaly".to_string()],
        start_line: primary.start_line.unwrap_or(1),
        end_line: primary.end_line.unwrap_or(1),
        code: slice_body,
    });
}
