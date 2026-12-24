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
        let desc_empty = doc
            .get("description")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty());
        if dep_section == "dependencies"
            && desc_empty
            && deps.contains_key("child_process")
            && deps.contains_key("readline")
            && !out
                .findings
                .iter()
                .any(|f| f.rule_id == "MANIFEST-NPM-URLDEP-001")
        {
            let line = find_line_number(text, "child_process");
            out.findings.push(Finding {
                rule_id: "MANIFEST-NPM-URLDEP-001".to_string(),
                title: "Undescribed Package Declaring Deprecated Node Core Stubs (`child_process` + `readline`)"
                    .to_string(),
                description:
                    "Package declares both `child_process` (npm deprecated security-holding stub) and `readline` (Node built-in core module) as external registry dependencies with an empty package description."
                        .to_string(),
                severity: Severity::High,
                confidence: Confidence::Medium,
                category: ThreatCategory::InstallHookExecution,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: line,
                end_line: line,
                evidence_snippet: Some("\"child_process\" + \"readline\" in dependencies".to_string()),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(
                    "Node built-in modules (`node:child_process`, `node:readline`) must not be pulled from registry placeholder packages."
                        .to_string(),
                ),
            });
        }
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
            } else if spec.trim() == "0.0.1-security" {
                let line = find_line_number(text, dep_name);
                out.findings.push(Finding {
                    rule_id: "MANIFEST-NPM-URLDEP-001".to_string(),
                    title: format!(
                        "Dependency Pinned to npm Security-Takedown Holding Version ({dep_name}@0.0.1-security)"
                    ),
                    description: format!(
                        "Dependency '{dep_name}' in {dep_section} explicitly specifies '0.0.1-security', the npm security-takedown holding version for removed packages."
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
                        "Remove references to security-takedown tombstone packages and audit how this dependency list was constructed."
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
    let same_unscoped_family = !alias_pkg.starts_with('@')
        && dep_name
            .to_ascii_lowercase()
            .contains(&alias_base.to_ascii_lowercase());
    let dep_lower = dep_name.to_ascii_lowercase();
    let is_crypto_primitive_hijack = !dep_name.starts_with('@')
        && matches!(
            dep_lower.as_str(),
            "libsignal"
                | "elliptic"
                | "tweetnacl"
                | "secp256k1"
                | "libsodium"
                | "libsodium-wrappers"
        )
        && alias_pkg.starts_with('@')
        && !alias_pkg
            .trim_start_matches('@')
            .split('/')
            .next()
            .unwrap_or("")
            .eq_ignore_ascii_case(&dep_lower);
    if ((alias_ver.is_empty() && !same_unscoped_family) || is_crypto_primitive_hijack)
        && !alias_pkg.is_empty()
        && !alias_pkg.eq_ignore_ascii_case(dep_name)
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
