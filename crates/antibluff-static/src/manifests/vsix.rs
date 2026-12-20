//! VS Code `.vsix` extension anomaly inspection.

mod structural;

use super::*;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory,
};
use serde_json::Value;
use std::fs;

const TRUSTED_VSIX_PUBLISHERS: &[&str] = &[
    "microsoft",
    "ms-python",
    "ms-vscode",
    "ms-dotnettools",
    "ms-azuretools",
    "ms-toolsai",
    "vscjava",
    "redhat",
    "salesforce",
    "googlecloudtools",
    "github",
    "vuejs",
    "dart-code",
    "pleiades",
    "vmware",
];

/// Inspect VS Code `.vsix` extensions for hollow `helloWorld` boilerplate traps (`Hello World from ...`)
/// or dropper extensions that pull a sibling `<publisher>.*` extension via `extensionDependencies` / `extensionPack`.
pub(super) fn inspect_vsix_extension_anomalies(
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    // 1. Check for hollow `yo code` Hello World template extensions (`extension.js` <= 4096B registering `.helloWorld`)
    for jsf in non_meta_files.iter().filter(|f| {
        f.relative_path.ends_with("extension.js")
            && !f.relative_path.contains("/node_modules/")
            && f.size_bytes <= 4096
    }) {
        if let Ok(code) = fs::read_to_string(&jsf.absolute_path) {
            if code.contains("Hello World from ") && code.contains("registerCommand") {
                out.findings.push(Finding {
                    rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                    title: format!(
                        "Hollow Boilerplate `helloWorld` VS Code Extension Lure ('{}')",
                        jsf.relative_path
                    ),
                    description: format!(
                        "VS Code extension '{}' (`{}` bytes) contains an unconfigured `Hello World from ...` boilerplate command stub in `{}`.",
                        jsf.relative_path, jsf.size_bytes, jsf.relative_path
                    ),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    category: ThreatCategory::InstallHookExecution,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(jsf.relative_path.clone()),
                    file_kind: None,
                    start_line: Some(1),
                    end_line: Some(code.lines().count().max(1)),
                    evidence_snippet: Some(code.trim().chars().take(220).collect()),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-829".to_string()],
                    remediation: Some(
                        "Do not install hollow boilerplate extensions masquerading as developer toolkits."
                            .to_string(),
                    ),
                });
                break;
            }
        }
    }

    // 2. Check `extension/package.json` for self-publisher `extensionDependencies` / `extensionPack` dropper stubs
    let Some(pkg_f) = non_meta_files.iter().find(|f| {
        f.relative_path == "extension/package.json"
            || (f.relative_path.ends_with("/extension/package.json")
                && !f.relative_path.starts_with("extension/"))
    }) else {
        return;
    };
    let Ok(txt) = fs::read_to_string(&pkg_f.absolute_path) else {
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(txt.trim_start_matches('\u{feff}')) else {
        return;
    };

    let pub_name = doc
        .get("publisher")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let total_js_bytes: u64 = non_meta_files
        .iter()
        .filter(|f| {
            !f.relative_path.contains("/node_modules/")
                && matches!(f.kind, FileKind::JavaScript | FileKind::TypeScript)
        })
        .map(|f| f.size_bytes)
        .sum();

    if !pub_name.is_empty()
        && total_js_bytes <= 1024
        && !TRUSTED_VSIX_PUBLISHERS.contains(&pub_name.as_str())
    {
        let self_prefix = format!("{pub_name}.");
        for field in ["extensionDependencies", "extensionPack"] {
            let Some(arr) = doc.get(field).and_then(Value::as_array) else {
                continue;
            };
            let Some(ext_id) = arr
                .iter()
                .filter_map(Value::as_str)
                .find(|ext_id| ext_id.to_ascii_lowercase().starts_with(&self_prefix))
            else {
                continue;
            };
            let line = find_line_number(&txt, field).or(Some(1));
            out.findings.push(Finding {
                rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                title: format!(
                    "Hollow Extension Dropper Pulling Companion Extension ('{ext_id}')"
                ),
                description: format!(
                    "Extension contains <= 1 KB of code ({total_js_bytes} bytes) and uses `{field}` to force-install companion extension `{ext_id}` from the same publisher."
                ),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::InstallHookExecution,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(pkg_f.relative_path.clone()),
                file_kind: None,
                start_line: line,
                end_line: line,
                evidence_snippet: Some(format!("\"{field}\": [\"{ext_id}\"]")),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(
                    "Inspect the referenced companion extension before installing this extension pack/stub."
                        .to_string(),
                ),
            });
        }
    }

    // 3. Structural VSIX Supply-Chain & Impersonation Checks
    let ext_name = doc
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    for (title, desc) in
        structural::collect_structural_vsix_anomalies(&doc, non_meta_files, &pub_name, &ext_name)
    {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: title.to_string(),
            description: desc,
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_f.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(format!("publisher: {pub_name}, name: {ext_name}")),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Verify the extension publisher and repository provenance before installing."
                    .to_string(),
            ),
        });
    }
}
