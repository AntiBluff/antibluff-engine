//! Unreferenced runtime dependency ratio checks (hollow stubs, code-rich droppers, majority unused).

use super::super::{find_line_number, package_has_established_history, ManifestAnalysisOutput};
use super::context::PhantomScanContext;
use super::helpers::{all_deps_foreign_to_pkg_name, package_age_days_at_publish};
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use serde_json::{Map, Value};

#[allow(clippy::too_many_arguments)]
pub(super) fn check_unreferenced_dep_ratios(
    artifact: &ExtractedArtifact,
    pkg_doc: &Value,
    curr_deps: &Map<String, Value>,
    pkg_name_str: &str,
    pkg_version: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    has_install_hook: bool,
    ctx: &PhantomScanContext,
    out: &mut ManifestAnalysisOutput,
) {
    let has_bin = pkg_doc.get("bin").is_some();
    let line = find_line_number(pkg_json_text, "dependencies");

    if ctx.referenced_non_type_deps == 0 && !has_bin && ctx.combined_code.len() <= 32_768 {
        let unref_list: Vec<String> = curr_deps
            .iter()
            .filter(|(k, _)| !k.starts_with("@types/"))
            .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or("*")))
            .collect();
        let pkg_lower = pkg_json_text.to_ascii_lowercase();
        let verified_live = artifact
            .metadata
            .get("registry_verified_live")
            .and_then(Value::as_bool)
            == Some(true);
        let is_unverified_foreign_stub = ctx.combined_code.len() <= 1024
            && !verified_live
            && artifact.metadata.is_empty()
            && !package_has_established_history(artifact)
            && (pkg_lower.contains("dependency confusion")
                || pkg_lower.contains("dependency-confusion")
                || (ctx.imported_npm_pkgs.is_empty()
                    && all_deps_foreign_to_pkg_name(&ctx.unreferenced_deps, pkg_name_str)));
        let (severity, confidence) = if has_install_hook {
            (Severity::High, Confidence::High)
        } else if is_unverified_foreign_stub {
            (Severity::High, Confidence::Medium)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
            title: "Hollow Stub Package with 100% Unreferenced Runtime Dependencies".to_string(),
            description: format!(
                "Package '{}' declares {} runtime dependencies ({}) in `package.json`, yet 0 of them are imported in its {} bytes of JS/TS code. This is a signature of dependency-chain malware loaders and reward-farming spam packages.",
                artifact.resolved_name,
                ctx.total_non_type_deps,
                unref_list.join(", "),
                ctx.combined_code.len()
            ),
            severity,
            confidence,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_rel_path.to_string()),
            file_kind: None,
            start_line: line,
            end_line: line,
            evidence_snippet: Some(format!(
                "0/{} dependencies imported in {}B code: [{}]",
                ctx.total_non_type_deps,
                ctx.combined_code.len(),
                unref_list.join(", ")
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Do not install stub packages that pull unreferenced transitive dependency chains."
                    .to_string(),
            ),
        });
    } else if ctx.referenced_non_type_deps == 0
        && !has_bin
        && ctx.combined_code.len() > 32_768
        && package_age_days_at_publish(artifact, pkg_version).is_some_and(|days| days <= 30)
        && all_deps_foreign_to_pkg_name(&ctx.unreferenced_deps, pkg_name_str)
    {
        let unref_list: Vec<String> = ctx
            .unreferenced_deps
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        let age_days = package_age_days_at_publish(artifact, pkg_version).unwrap_or(0);
        let (severity, confidence) = if has_install_hook {
            (Severity::High, Confidence::High)
        } else {
            (Severity::High, Confidence::Medium)
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
            title: "Code-Rich Package with 100% Unreferenced Foreign Runtime Dependencies"
                .to_string(),
            description: format!(
                "Package '{}' ships {} bytes of real code, was {} day(s) old when this release shipped, and declares {} runtime dependencies ({}) that it never imports or references anywhere in its source or documentation. Substantial code as cover for an unreferenced foreign dependency chain is the dependency-chain dropper shape; the young package age is what separates it from an untidy established package.",
                artifact.resolved_name,
                ctx.combined_code.len(),
                age_days,
                ctx.total_non_type_deps,
                unref_list.join(", ")
            ),
            severity,
            confidence,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_rel_path.to_string()),
            file_kind: None,
            start_line: line,
            end_line: line,
            evidence_snippet: Some(format!(
                "0/{} dependencies imported in {}B code; package age at publish: {} day(s): [{}]",
                ctx.total_non_type_deps,
                ctx.combined_code.len(),
                age_days,
                unref_list.join(", ")
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "A dependency the package never imports is how droppers ride a legitimate-looking cover; verify the target of the chain before installing."
                    .to_string(),
            ),
        });
    } else if ctx.total_non_type_deps >= 3
        && ctx.unreferenced_deps.len() >= 2
        && ctx.unreferenced_deps.len() * 2 >= ctx.total_non_type_deps
        && !has_bin
        && ctx.combined_code.len() <= 32_768
    {
        let unref_list: Vec<String> = ctx
            .unreferenced_deps
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        let pkg_lower = pkg_json_text.to_ascii_lowercase();
        let verified_live = artifact
            .metadata
            .get("registry_verified_live")
            .and_then(Value::as_bool)
            == Some(true);
        let is_unverified_foreign_stub = ctx.combined_code.len() <= 1024
            && !verified_live
            && !package_has_established_history(artifact)
            && (pkg_lower.contains("dependency confusion")
                || pkg_lower.contains("dependency-confusion"));
        let (severity, confidence) = if has_install_hook {
            (Severity::High, Confidence::High)
        } else if is_unverified_foreign_stub {
            (Severity::High, Confidence::Medium)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
            title: format!(
                "Majority Unreferenced Runtime Dependencies ({}/{} Unused)",
                ctx.unreferenced_deps.len(),
                ctx.total_non_type_deps
            ),
            description: format!(
                "Package '{}' declares {} runtime dependencies in `package.json`, but {}/{} ([{}]) are never imported anywhere in the package's codebase. This is a signature of trojan dependency-chain injection and spam packages.",
                artifact.resolved_name,
                ctx.total_non_type_deps,
                ctx.unreferenced_deps.len(),
                ctx.total_non_type_deps,
                unref_list.join(", ")
            ),
            severity,
            confidence,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_rel_path.to_string()),
            file_kind: None,
            start_line: line,
            end_line: line,
            evidence_snippet: Some(format!(
                "{}/{} dependencies unreferenced: [{}]",
                ctx.unreferenced_deps.len(),
                ctx.total_non_type_deps,
                unref_list.join(", ")
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Audit unreferenced runtime dependencies for hidden install hooks or import-time payloads."
                    .to_string(),
            ),
        });
    }
}
