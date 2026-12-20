//! Cloned-repository injected dependencies and bidirectional dependency-swap checks.

use super::super::{
    find_line_number, is_node_builtin_module, package_name_has_token, same_package_identity,
    ManifestAnalysisOutput,
};
use super::context::PhantomScanContext;
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[allow(clippy::too_many_arguments)]
pub(super) fn check_cloned_repo_injected_dep(
    artifact: &ExtractedArtifact,
    pkg_doc: &Value,
    curr_deps: &Map<String, Value>,
    pkg_name_str: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    ctx: &PhantomScanContext,
    out: &mut ManifestAnalysisOutput,
) {
    let repo_str = pkg_doc
        .get("repository")
        .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(Value::as_str)))
        .unwrap_or("");
    let repo_slug = repo_str
        .trim_end_matches(".git")
        .rsplit('/')
        .next()
        .unwrap_or("");
    let has_monorepo_directory = pkg_doc
        .get("repository")
        .and_then(|r| r.get("directory"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let is_cloned_repo_mismatch = !has_monorepo_directory
        && !repo_slug.is_empty()
        && !pkg_name_str.is_empty()
        && !pkg_name_str.starts_with('@')
        && !same_package_identity(pkg_name_str, repo_slug)
        && !pkg_name_str
            .strip_prefix(repo_slug)
            .is_some_and(|r| r.starts_with('-'))
        && !pkg_name_str
            .strip_suffix(repo_slug)
            .is_some_and(|p| p.ends_with('/'));

    for (unref_name, unref_ver) in &ctx.unreferenced_deps {
        let lower_dep = unref_name.to_ascii_lowercase();
        let tool_family = if lower_dep.starts_with("eslint-") {
            Some("eslint")
        } else if lower_dep.contains("supertest") {
            Some("supertest")
        } else if lower_dep.starts_with("jest-") {
            Some("jest")
        } else if lower_dep.starts_with("mocha-") {
            Some("mocha")
        } else {
            None
        };
        let ships_the_tool = tool_family.is_some_and(|family| {
            curr_deps.keys().any(|k| {
                let k = k.to_ascii_lowercase();
                k == family
                    || k.strip_prefix(family).is_some_and(|r| r.starts_with('/'))
                    || (family == "eslint" && (k == "@eslint/js" || k.starts_with("@eslint/")))
            })
        });
        let is_linter_or_test_in_runtime = tool_family
            .is_some_and(|family| !package_name_has_token(pkg_name_str, family) && !ships_the_tool);
        if is_linter_or_test_in_runtime
            || (is_cloned_repo_mismatch && ctx.combined_code.len() <= 16_384)
        {
            let verified_own_repo = !is_cloned_repo_mismatch
                && !repo_slug.is_empty()
                && artifact
                    .metadata
                    .get("registry_verified_live")
                    .and_then(Value::as_bool)
                    == Some(true);
            let (inj_sev, inj_conf) = if verified_own_repo {
                (Severity::Medium, Confidence::Medium)
            } else {
                (Severity::Critical, Confidence::High)
            };
            let line_no = find_line_number(pkg_json_text, unref_name);
            out.findings.push(Finding {
                rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
                title: format!(
                    "Injected Unreferenced Runtime Dependency in Cloned Package ('{unref_name}': '{unref_ver}')"
                ),
                description: format!(
                    "Package '{}' (cloned from repository '{repo_str}') injects `{unref_name}: {unref_ver}` into runtime `dependencies`, yet `{unref_name}` has 0 imports anywhere in the codebase.",
                    artifact.resolved_name
                ),
                severity: inj_sev,
                confidence: inj_conf,
                category: ThreatCategory::InstallHookExecution,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(pkg_json_rel_path.to_string()),
                file_kind: None,
                start_line: line_no,
                end_line: line_no,
                evidence_snippet: Some(format!(
                    "\"{unref_name}\": \"{unref_ver}\" (0 imports in code; repo='{repo_str}')"
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string(), "CWE-506".to_string()],
                remediation: Some(format!(
                    "Do not install '{}'; inspect transitive dependency '{unref_name}@{unref_ver}' for malicious install hooks.",
                    artifact.resolved_name
                )),
            });
            break;
        }
    }
}

pub(super) fn check_bidirectional_dep_swap(
    artifact: &ExtractedArtifact,
    pkg_doc: &Value,
    pkg_name_str: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    ctx: &PhantomScanContext,
    out: &mut ManifestAnalysisOutput,
) {
    let has_exact_pinned_unref = ctx.unreferenced_deps.iter().any(|(_, v)| {
        !v.is_empty()
            && v.chars().next().is_some_and(|c| c.is_ascii_digit())
            && !v.contains("||")
            && !v.contains(' ')
    });
    if !out.findings.is_empty()
        || !has_exact_pinned_unref
        || pkg_name_str.starts_with('@')
        || ctx.combined_code.len() > 32_768
    {
        return;
    }

    let mut all_declared = BTreeSet::new();
    for sec in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(obj) = pkg_doc.get(sec).and_then(Value::as_object) {
            for k in obj.keys() {
                all_declared.insert(k.as_str());
            }
        }
    }
    let undeclared_imports: Vec<&str> = ctx
        .imported_npm_pkgs
        .iter()
        .map(String::as_str)
        .filter(|&s| !all_declared.contains(s) && s != pkg_name_str && !is_node_builtin_module(s))
        .collect();
    if undeclared_imports.is_empty() {
        return;
    }
    let unref_names: Vec<&str> = ctx
        .unreferenced_deps
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    let line = find_line_number(pkg_json_text, unref_names[0]);
    out.findings.push(Finding {
        rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
        title: format!(
            "Mismatched Unreferenced Dependency & Undeclared Module Import (unref: [{}], undeclared: [{}])",
            unref_names.join(", "),
            undeclared_imports.join(", ")
        ),
        description: format!(
            "Package '{}' declares unreferenced runtime dependency [{}] in `package.json` while importing undeclared external package [{}] in its code, a signature of tampered trojan dependency swaps.",
            artifact.resolved_name,
            unref_names.join(", "),
            undeclared_imports.join(", ")
        ),
        severity: Severity::High,
        confidence: Confidence::High,
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(pkg_json_rel_path.to_string()),
        file_kind: None,
        start_line: line,
        end_line: line,
        evidence_snippet: Some(format!(
            "unreferenced in package.json: {unref_names:?} | undeclared in code: {undeclared_imports:?}"
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-829".to_string()],
        remediation: Some(
            "Inspect both the unreferenced dependency in `package.json` and the undeclared module imported in code."
                .to_string(),
        ),
    });
}
