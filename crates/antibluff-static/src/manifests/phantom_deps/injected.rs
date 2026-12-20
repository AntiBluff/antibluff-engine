//! Newly injected runtime dependency detection and circular self-reference checks.

use super::super::{
    family_peer_of_existing, find_line_number, is_runtime_helper_dep,
    npm_has_install_lifecycle_hook, DepReferenceContext, ManifestAnalysisOutput,
};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[allow(clippy::too_many_arguments)]
pub(super) fn check_newly_injected_deps(
    curr_deps: &Map<String, Value>,
    prev_set: &BTreeSet<String>,
    prev_version_label: &str,
    pkg_version: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    dep_ctx: &DepReferenceContext<'_>,
    out: &mut ManifestAnalysisOutput,
) {
    let declared: Vec<&str> = curr_deps.keys().map(String::as_str).collect();
    for (dep_name, dep_ver_val) in curr_deps {
        if is_runtime_helper_dep(dep_name) {
            continue;
        }
        if prev_set.contains(dep_name) || dep_ctx.is_referenced_or_exempt(dep_name) {
            continue;
        }
        if family_peer_of_existing(dep_name, &declared, prev_set, dep_ctx) {
            continue;
        }
        let dep_ver = dep_ver_val.as_str().unwrap_or("*");
        let line_no = find_line_number(pkg_json_text, dep_name);
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
            title: format!(
                "Newly Injected Unreferenced Runtime Dependency ('{dep_name}': '{dep_ver}')"
            ),
            description: format!(
                "Version '{pkg_version}' newly added runtime dependency `{dep_name}: {dep_ver}` (not present in '{prev_version_label}'), yet '{dep_name}' is never imported or referenced anywhere in the package's source, dist code, or documentation. This is the shape of account-takeover dependency injection, but it is also common in untidy manifests; it needs corroborating behavioural evidence to be conclusive."
            ),
            severity: Severity::High,
            confidence: Confidence::Medium,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_rel_path.to_string()),
            file_kind: None,
            start_line: line_no,
            end_line: line_no,
            evidence_snippet: Some(format!(
                "Added in {pkg_version} (vs {prev_version_label}): \"{dep_name}\": \"{dep_ver}\" (0 imports in package code)"
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string(), "CWE-506".to_string()],
            remediation: Some(format!(
                "Do not install version {pkg_version}; inspect transitive package '{dep_name}@{dep_ver}' for malicious install hooks or payloads."
            )),
        });

        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("phantom-dep-{pkg_json_rel_path}-{dep_name}"),
            file_path: pkg_json_rel_path.to_string(),
            language: "json".to_string(),
            trigger_reason: format!(
                "Newly injected runtime dependency '{dep_name}' in version {pkg_version} with 0 imports in package code"
            ),
            sources: vec![format!("dependencies.{dep_name}")],
            sinks: vec!["transitive_npm_install".to_string()],
            start_line: line_no.unwrap_or(1),
            end_line: line_no.unwrap_or(1),
            code: format!(
                "// {pkg_json_rel_path} (version {pkg_version} vs previous {prev_version_label}):\n// Newly added dependency '{dep_name}' is never imported in any JS/TS file in the package:\n\"{dep_name}\": \"{dep_ver}\""
            ),
        });
    }
}

pub(super) fn check_self_referential_dep(
    pkg_doc: &Value,
    curr_deps: &Map<String, Value>,
    pkg_name_str: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    combined_code_len: usize,
    out: &mut ManifestAnalysisOutput,
) {
    if pkg_name_str.is_empty() || !curr_deps.contains_key(pkg_name_str) {
        return;
    }
    let self_ver = curr_deps
        .get(pkg_name_str)
        .and_then(Value::as_str)
        .unwrap_or("*");
    let has_hook_for_self = npm_has_install_lifecycle_hook(pkg_doc);
    let (self_sev, self_conf) = if !has_hook_for_self && combined_code_len > 4096 {
        (Severity::Medium, Confidence::Medium)
    } else {
        (Severity::High, Confidence::High)
    };
    let line = find_line_number(pkg_json_text, "dependencies");
    out.findings.push(Finding {
        rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
        title: format!("Circular Self-Referential Runtime Dependency ('{pkg_name_str}': '{self_ver}')"),
        description: format!(
            "Package '{pkg_name_str}' declares itself (`{pkg_name_str}: {self_ver}`) in `dependencies`, a known dependency-confusion / install-loop anomaly."
        ),
        severity: self_sev,
        confidence: self_conf,
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(pkg_json_rel_path.to_string()),
        file_kind: None,
        start_line: line,
        end_line: line,
        evidence_snippet: Some(format!("\"{pkg_name_str}\": \"{self_ver}\"")),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-829".to_string()],
        remediation: Some(
            "Remove circular self-referential dependencies and verify the package namespace."
                .to_string(),
        ),
    });
}
