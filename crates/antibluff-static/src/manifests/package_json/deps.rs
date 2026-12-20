//! Runtime dependency spec checks for `package.json` (remote URLs and unpinned `npm:` aliases).

use super::super::{find_line_number, ManifestAnalysisOutput};
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use serde_json::Value;

pub(super) fn inspect_runtime_dependencies(
    relative_path: &str,
    text: &str,
    doc: &Value,
    out: &mut ManifestAnalysisOutput,
) {
    for dep_section in ["dependencies", "optionalDependencies"] {
        let Some(deps) = doc.get(dep_section).and_then(Value::as_object) else {
            continue;
        };
        for (dep_name, dep_val) in deps {
            let Some(spec) = dep_val.as_str() else {
                continue;
            };
            if spec.starts_with("http://")
                || spec.starts_with("https://")
                || spec.starts_with("git+")
                || spec.starts_with("github:")
            {
                let is_github_spec = spec.starts_with("github:") || spec.contains("github.com/");
                let is_sha_pinned = spec.rsplit_once('#').is_some_and(|(_, rev)| {
                    rev.len() == 40 && rev.chars().all(|c| c.is_ascii_hexdigit())
                });
                if is_github_spec && is_sha_pinned {
                    continue;
                }
                if out
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "MANIFEST-NPM-URLDEP-001")
                {
                    continue;
                }
                // A branch, a tag or a short hash can be moved after the
                // release: what installs is not fixed and not in the archive.
                let url_conf = if is_github_spec {
                    Confidence::Medium
                } else {
                    Confidence::High
                };
                let line = find_line_number(text, dep_name);
                out.findings.push(Finding {
                    rule_id: "MANIFEST-NPM-URLDEP-001".to_string(),
                    title: format!("Unpinned Remote URL Dependency ({dep_name})"),
                    description: format!(
                        "Dependency '{dep_name}' in {dep_section} points directly to an external tarball or git repository ('{spec}'), bypassing registry immutability."
                    ),
                    severity: Severity::High,
                    confidence: url_conf,
                    category: ThreatCategory::InstallHookExecution,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(relative_path.to_string()),
                    file_kind: None,
                    start_line: line,
                    end_line: line,
                    evidence_snippet: Some(format!("\"{dep_name}\": \"{spec}\"")),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-829".to_string()],
                    remediation: Some(
                        "Replace remote tarball/git dependencies with pinned registry versions."
                            .to_string(),
                    ),
                });
            } else if let Some(alias_body) = spec.strip_prefix("npm:") {
                inspect_unpinned_npm_alias(
                    relative_path,
                    text,
                    dep_section,
                    dep_name,
                    spec,
                    alias_body,
                    out,
                );
            }
        }
    }
}

fn inspect_unpinned_npm_alias(
    relative_path: &str,
    text: &str,
    dep_section: &str,
    dep_name: &str,
    spec: &str,
    alias_body: &str,
    out: &mut ManifestAnalysisOutput,
) {
    // `npm:<pkg>[@<version>]` aliases `require(dep_name)` to another npm package.
    // Legitimate side-by-side aliases (`"string-width-cjs": "npm:string-width@^4.2.0"`)
    // include an explicit version range (`@<semver>`). An unpinned `npm:<other-pkg>`
    // (no `@version` suffix) redirecting `dep_name` to a different package name resolves
    // a mutable `latest` tag while hijacking `require(dep_name)`.
    let (alias_pkg, alias_ver) = if let Some(rest) = alias_body.strip_prefix('@') {
        match rest.split_once('@') {
            Some((scoped, ver)) => (format!("@{scoped}"), ver.trim()),
            None => (alias_body.trim().to_string(), ""),
        }
    } else {
        match alias_body.split_once('@') {
            Some((unscoped, ver)) => (unscoped.trim().to_string(), ver.trim()),
            None => (alias_body.trim().to_string(), ""),
        }
    };
    let alias_base = alias_pkg.rsplit('/').next().unwrap_or(&alias_pkg);
    if alias_ver.is_empty()
        && !alias_pkg.is_empty()
        && !alias_pkg.eq_ignore_ascii_case(dep_name)
        && !dep_name
            .to_ascii_lowercase()
            .contains(&alias_base.to_ascii_lowercase())
        && !out
            .findings
            .iter()
            .any(|f| f.rule_id == "MANIFEST-NPM-URLDEP-001")
    {
        let line = find_line_number(text, dep_name);
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-URLDEP-001".to_string(),
            title: format!("Unpinned Dependency Alias Redirect ({dep_name} -> {alias_pkg})"),
            description: format!(
                "Dependency '{dep_name}' in {dep_section} redirects imports to a different npm package ('{spec}') with no version constraint, allowing mutable dist-tag substitution under `{dep_name}`."
            ),
            severity: Severity::High,
            confidence: Confidence::Medium,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: line,
            end_line: line,
            evidence_snippet: Some(format!("\"{dep_name}\": \"{spec}\"")),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Import the target package directly with an explicit semver pin rather than redirecting another module name to an unpinned alias."
                    .to_string(),
            ),
        });
    }
}
