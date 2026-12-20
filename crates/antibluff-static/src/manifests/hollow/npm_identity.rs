//! npm secondary-manifest identity mismatch, executable SVG main, and `.node` takedown history checks.

use super::super::{find_line_number, same_package_identity, ManifestAnalysisOutput};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use serde_json::Value;
use std::fs;

pub(super) fn inspect_npm_identity_and_special_mains(
    artifact: &ExtractedArtifact,
    pkg_json_rel_path: &str,
    text: &str,
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let main_field = doc.get("main").and_then(Value::as_str).unwrap_or("");
    let pkg_name = doc.get("name").and_then(Value::as_str).unwrap_or("");

    // Secondary manifest name mismatch (e.g. `bower.json` or `package-lock-old.json` next to `package.json`)
    if !pkg_name.is_empty() {
        let pkg_dir = pkg_json_rel_path
            .rsplit_once('/')
            .map_or("", |(dir, _)| dir);
        for sec_file in non_meta_files {
            let (sec_dir, sec_name) = sec_file
                .relative_path
                .rsplit_once('/')
                .unwrap_or(("", sec_file.relative_path.as_str()));
            if (sec_name != "bower.json" && sec_name != "package-lock-old.json")
                || sec_dir != pkg_dir
            {
                continue;
            }
            let Ok(sec_text) = fs::read_to_string(&sec_file.absolute_path) else {
                continue;
            };
            let Ok(sec_doc) = serde_json::from_str::<Value>(&sec_text) else {
                continue;
            };
            let Some(declared_name) = sec_doc.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !declared_name.is_empty() && !same_package_identity(pkg_name, declared_name) {
                out.findings.push(Finding {
                    rule_id: "MANIFEST-IDENTITY-MISMATCH-001".to_string(),
                    title: format!(
                        "Cloned Package Identity Mismatch ('{pkg_name}' vs '{declared_name}')"
                    ),
                    description: format!(
                        "`package.json` declares name '{pkg_name}', whereas bundled '{}' declares upstream package name '{declared_name}', a signature of cloned typosquatting packages.",
                        sec_file.relative_path
                    ),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    category: ThreatCategory::BackdoorObfuscation,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(sec_file.relative_path.clone()),
                    file_kind: None,
                    start_line: Some(1),
                    end_line: Some(1),
                    evidence_snippet: Some(format!(
                        "package.json name='{pkg_name}' vs {} name='{declared_name}'",
                        sec_file.relative_path
                    )),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-829".to_string()],
                    remediation: Some(
                        "Verify the official upstream package name; this package appears to be a cloned typosquat."
                            .to_string(),
                    ),
                });
            }
        }
    }

    // Executable SVG as npm main entrypoint
    if main_field.ends_with(".svg") {
        if let Some(svg_f) = non_meta_files
            .iter()
            .find(|f| f.relative_path.ends_with(main_field))
        {
            if let Ok(svg_txt) = fs::read_to_string(&svg_f.absolute_path) {
                if svg_txt.contains("<script>") && svg_txt.contains("<foreignObject") {
                    out.findings.push(Finding {
                        rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                        title: format!(
                            "NPM Package Using Executable SVG (`{main_field}`) as Main Entrypoint"
                        ),
                        description: format!(
                            "Package '{}' sets `main` to `{main_field}` containing `<foreignObject>` and `<script>` payload blocks, abusing npm/CDN hosting to serve executable SVG web pages.",
                            artifact.resolved_name
                        ),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        category: ThreatCategory::BackdoorObfuscation,
                        engine: DetectionEngine::ManifestAudit,
                        file_path: Some(svg_f.relative_path.clone()),
                        file_kind: None,
                        start_line: Some(1),
                        end_line: Some(10),
                        evidence_snippet: Some(svg_txt.chars().take(240).collect()),
                        cve_ids: vec![],
                        cwe_ids: vec!["CWE-79".to_string(), "CWE-506".to_string()],
                        remediation: Some(
                            "Remove packages that use executable SVG files as their npm main entrypoint."
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }

    // Native-only `.node` binary package linked to `0.0.1-security` holding takedown
    if main_field.ends_with(".node") {
        if let Some(pinfo_file) = artifact.files.iter().find(|f| {
            f.relative_path.contains("package_info-") && f.relative_path.ends_with(".json")
        }) {
            if let Ok(pinfo_text) = fs::read_to_string(&pinfo_file.absolute_path) {
                if pinfo_text.contains("0.0.1-security")
                    || pinfo_text.contains("security holding package")
                {
                    let line = find_line_number(text, "main").or(Some(1));
                    out.findings.push(Finding {
                        rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                        title: "Native Binary Addon Package Linked to npm Security-Holder Takedown"
                            .to_string(),
                        description: format!(
                            "Package '{}' ships a raw native binary entrypoint (`{main_field}`) with zero JS wrapper files and has an npm `0.0.1-security` security-holder takedown record in its version history.",
                            artifact.resolved_name
                        ),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        category: ThreatCategory::SuspiciousBinaryCapability,
                        engine: DetectionEngine::ManifestAudit,
                        file_path: Some(pkg_json_rel_path.to_string()),
                        file_kind: None,
                        start_line: line,
                        end_line: line,
                        evidence_snippet: Some(format!(
                            "main: \"{main_field}\" + registry 0.0.1-security takedown history"
                        )),
                        cve_ids: vec![],
                        cwe_ids: vec!["CWE-829".to_string(), "CWE-506".to_string()],
                        remediation: Some(
                            "Do not install native binary packages that have been flagged or replaced by npm security-holder takedowns."
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }
}
