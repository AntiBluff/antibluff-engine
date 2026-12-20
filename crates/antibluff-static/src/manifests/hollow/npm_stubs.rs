//! npm hollow entrypoint stubs and 0-code placeholder checks.

use super::super::ManifestAnalysisOutput;
use super::archive_checks::extract_incomplete_finding;
use super::npm_entrypoints::{npm_has_install_lifecycle_hook, verify_npm_manifest_entrypoints};
use super::npm_main_stub::inspect_main_stub_and_passthrough;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use serde_json::Value;

#[allow(clippy::too_many_arguments)]
pub(super) fn inspect_npm_package_stubs(
    artifact: &ExtractedArtifact,
    pkg_json_rel_path: &str,
    text: &str,
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    code_or_bin_count: usize,
    registry_promises_content: bool,
    out: &mut ManifestAnalysisOutput,
) {
    let main_field = doc.get("main").and_then(Value::as_str).unwrap_or("");
    let is_stub = doc.get("stub").and_then(Value::as_bool).unwrap_or(false);
    let has_types = doc.get("types").is_some()
        || doc.get("typings").is_some()
        || non_meta_files
            .iter()
            .any(|f| f.relative_path.ends_with(".d.ts"));
    let has_web_assets = non_meta_files.iter().any(|f| {
        let p = f.relative_path.to_ascii_lowercase();
        p.ends_with(".html")
            || p.ends_with(".css")
            || p.ends_with(".scss")
            || p.ends_with(".less")
            || p.ends_with(".svg")
            || p.ends_with(".woff")
            || p.ends_with(".woff2")
            || p.ends_with(".ttf")
    });

    verify_npm_manifest_entrypoints(
        &artifact.resolved_name,
        pkg_json_rel_path,
        text,
        doc,
        non_meta_files,
        out,
    );

    if !main_field.is_empty() {
        inspect_main_stub_and_passthrough(artifact, main_field, doc, non_meta_files, out);
    }

    let ships_data_deliverable = non_meta_files.iter().any(|f| {
        let lower = f.relative_path.to_ascii_lowercase();
        let fname = lower.rsplit('/').next().unwrap_or(lower.as_str());
        let is_universal = fname == "package.json"
            || fname == "package-lock.json"
            || fname.starts_with("license")
            || fname.starts_with("readme")
            || fname.starts_with("changelog")
            || fname.starts_with("notice")
            || fname == "security.md"
            || fname.ends_with(".md");
        !is_universal
            && (lower.ends_with(".json")
                || lower.ends_with(".jsonc")
                || lower.ends_with(".txt")
                || lower.ends_with(".csv")
                || lower.ends_with(".tsv")
                || lower.ends_with(".yaml")
                || lower.ends_with(".yml")
                || lower.ends_with(".xml")
                || lower.ends_with(".ndjson")
                || lower.ends_with(".sql")
                || lower.ends_with(".dat")
                || lower.ends_with(".toml"))
            && f.size_bytes >= 256
    });
    let declares_related_bridge_dep = doc
        .get("dependencies")
        .and_then(Value::as_object)
        .is_some_and(|deps| {
            let pkg_unscoped = artifact
                .resolved_name
                .rsplit('/')
                .next()
                .unwrap_or(artifact.resolved_name.as_str());
            let strip_version_suffix = |s: &str| {
                s.split_once('@')
                    .map_or(s, |(stem, _)| stem)
                    .trim_end_matches("-bridge")
                    .to_ascii_lowercase()
            };
            let b = strip_version_suffix(pkg_unscoped);
            !b.is_empty()
                && deps.keys().any(|dep| {
                    let dep_unscoped = dep.rsplit('/').next().unwrap_or(dep);
                    let a = strip_version_suffix(dep_unscoped);
                    !a.is_empty() && (a == b || a.starts_with(&b) || b.starts_with(&a))
                })
        });

    if out.findings.is_empty()
        && code_or_bin_count == 0
        && !has_types
        && !has_web_assets
        && (is_stub || non_meta_files.len() <= 3)
    {
        if registry_promises_content && !is_stub {
            out.findings.push(extract_incomplete_finding(
                &artifact.resolved_name,
                &format!(
                    "{} deliverable files and no executable code",
                    non_meta_files.len()
                ),
            ));
        } else {
            let is_npm_security_takedown_holder = artifact.resolved_version == "0.0.1-security"
                && !npm_has_install_lifecycle_hook(doc)
                && doc
                    .get("dependencies")
                    .and_then(Value::as_object)
                    .is_none_or(|d| d.is_empty());
            let data_only_or_bridge = ships_data_deliverable
                || declares_related_bridge_dep
                || is_npm_security_takedown_holder;
            out.findings.push(Finding {
                rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                title: if data_only_or_bridge {
                    "Data-Only or Bridge Package (No Executable Code)".to_string()
                } else {
                    "Hollow npm Stub / Placeholder Package (Zero Code Files)".to_string()
                },
                description: format!(
                    "Package '{}' contains zero executable code or asset files (stub={is_stub}){}.{}",
                    artifact.resolved_name,
                    if ships_data_deliverable {
                        " but ships data deliverables"
                    } else if declares_related_bridge_dep {
                        " and declares a same-name dependency (bridge/metapackage shape)"
                    } else {
                        ""
                    },
                    if data_only_or_bridge {
                        " Nothing this package ships executes, so the stub is context rather than evidence; a real squatting placeholder keeps no deliverable and no related dependency."
                    } else {
                        " This is a signature of dependency-confusion squatting or staged placeholder packages."
                    }
                ),
                severity: if data_only_or_bridge {
                    Severity::Medium
                } else {
                    Severity::High
                },
                confidence: if data_only_or_bridge {
                    Confidence::Medium
                } else {
                    Confidence::High
                },
                category: ThreatCategory::InstallHookExecution,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(pkg_json_rel_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(1),
                evidence_snippet: Some(text.chars().take(260).collect()),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(if data_only_or_bridge {
                    "Nothing executes from this package; verify its data or its bridge dependency is the one you intended."
                        .to_string()
                } else {
                    "Reject hollow dependency-confusion placeholder packages and scope internal package names."
                        .to_string()
                }),
            });
        }
    }
}
