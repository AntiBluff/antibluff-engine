//! Trojan wrapper, typosquatted security primitive, and companion-delegation dependency checks.

use super::super::{
    detect_companion_delegation, detect_typosquat_or_primitive_mimicry, find_line_number,
    package_has_established_history, ManifestAnalysisOutput,
};
use super::context::PhantomScanContext;
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, SuspiciousSlice,
    ThreatCategory,
};
use serde_json::{Map, Value};

#[allow(clippy::too_many_arguments)]
pub(super) fn check_trojan_and_typosquat_deps(
    artifact: &ExtractedArtifact,
    curr_deps: &Map<String, Value>,
    pkg_name_str: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    ctx: &PhantomScanContext,
    out: &mut ManifestAnalysisOutput,
) {
    let mut suspicious_shim_or_eval_deps = Vec::new();
    let mut typosquat_primitive_deps = Vec::new();
    for (dep_name, dep_ver_val) in curr_deps {
        let dep_ver = dep_ver_val.as_str().unwrap_or("");
        let is_builtin_shim = matches!(
            dep_name.as_str(),
            "fs" | "child_process"
                | "os"
                | "net"
                | "http"
                | "https"
                | "dgram"
                | "dns"
                | "tls"
                | "crypto"
                | "path"
                | "util"
                | "stream"
                | "buffer"
        ) && !ctx.imported_npm_pkgs.contains(dep_name.as_str());
        let is_security_holder = dep_ver.contains("security");
        let is_eval_hook_pkg = dep_name.contains("-eval") || dep_name.starts_with("eval-");

        if is_builtin_shim || is_security_holder || is_eval_hook_pkg {
            suspicious_shim_or_eval_deps.push(format!("{dep_name}: {dep_ver}"));
        }

        // General Edit-Distance Typosquat / Security-Primitive Mimicry & Companion Pass-Through Delegation
        let is_umbrella_child = !pkg_name_str.is_empty()
            && dep_name
                .strip_prefix(pkg_name_str)
                .is_some_and(|r| r.starts_with('-'));
        let typosquat_match = if is_umbrella_child {
            None
        } else {
            detect_typosquat_or_primitive_mimicry(dep_name)
        };
        let is_companion_delegation =
            detect_companion_delegation(pkg_name_str, dep_name, &ctx.imported_npm_pkgs);

        if let Some(target_prim) = typosquat_match {
            typosquat_primitive_deps.push(format!(
                "{dep_name}: {dep_ver} (edit-distance mimic of '{target_prim}')"
            ));
        } else if is_companion_delegation {
            typosquat_primitive_deps.push(format!(
                "{dep_name}: {dep_ver} (sole delegated companion dependency)"
            ));
        }
    }

    let dep_line = find_line_number(pkg_json_text, "dependencies");

    if !typosquat_primitive_deps.is_empty() {
        let only_companion_delegation = typosquat_primitive_deps
            .iter()
            .all(|d| d.contains("(sole delegated companion dependency)"));
        let (sev, conf) = if only_companion_delegation && package_has_established_history(artifact)
        {
            (Severity::Medium, Confidence::Medium)
        } else {
            (Severity::Critical, Confidence::High)
        };
        let joined = typosquat_primitive_deps.join(", ");
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
            title: format!(
                "Delegated Trojan / Typosquatted Security Primitive Dependency ([{joined}])"
            ),
            description: format!(
                "Package '{}' declares and invokes a typosquatted security/network primitive or delegated import-time boot dependency ([{joined}]).{}",
                artifact.resolved_name,
                if sev == Severity::Medium {
                    " The package has an established release history, so the delegation shape alone is graded as context rather than evidence."
                } else {
                    ""
                }
            ),
            severity: sev,
            confidence: conf,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_rel_path.to_string()),
            file_kind: None,
            start_line: dep_line,
            end_line: dep_line,
            evidence_snippet: Some(joined.clone()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string(), "CWE-829".to_string()],
            remediation: Some(
                "Remove this package and inspect the delegated dependency for credential theft or backdoor execution."
                    .to_string(),
            ),
        });

        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("delegated-trojan-dep-{pkg_json_rel_path}"),
            file_path: pkg_json_rel_path.to_string(),
            language: "javascript".to_string(),
            trigger_reason: format!(
                "Delegated trojan / typosquatted primitive dependency [{joined}]"
            ),
            sources: typosquat_primitive_deps,
            sinks: vec!["delegated_dependency_execution".to_string()],
            start_line: 1,
            end_line: ctx.combined_code.lines().count().max(1),
            code: format!(
                "// package.json:\n{pkg_json_text}\n\n// entrypoint code:\n{}",
                ctx.combined_code.chars().take(3500).collect::<String>()
            ),
        });
    }

    let has_explicit_eval_dep = curr_deps
        .keys()
        .any(|d| d.contains("-eval") || d.starts_with("eval-"));
    if (suspicious_shim_or_eval_deps.len() >= 2 || has_explicit_eval_dep)
        && ctx.combined_code.len() <= 16_384
    {
        let joined = suspicious_shim_or_eval_deps.join(", ");
        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-PHANTOM-DEP-001".to_string(),
            title: "Trojan Wrapper with Unreferenced Node Core Shims & Eval Hook Dependency"
                .to_string(),
            description: format!(
                "Package '{}' declares suspicious Node core module shims / security-holder versions and eval hook packages in `dependencies` ([{joined}]), a known pattern of trojanized utility libraries.",
                artifact.resolved_name
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_rel_path.to_string()),
            file_kind: None,
            start_line: dep_line,
            end_line: dep_line,
            evidence_snippet: Some(joined.clone()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string(), "CWE-829".to_string()],
            remediation: Some(
                "Remove this trojanized wrapper package and use the official upstream library directly."
                    .to_string(),
            ),
        });

        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("trojan-dep-wrapper-{pkg_json_rel_path}"),
            file_path: pkg_json_rel_path.to_string(),
            language: "javascript".to_string(),
            trigger_reason: format!(
                "Trojan wrapper dependencies [{joined}] + library entrypoint code"
            ),
            sources: suspicious_shim_or_eval_deps,
            sinks: vec!["trojan_dependency_invocation".to_string()],
            start_line: 1,
            end_line: ctx.combined_code.lines().count().max(1),
            code: format!(
                "// package.json:\n{pkg_json_text}\n\n// entrypoint code:\n{}",
                ctx.combined_code.chars().take(3500).collect::<String>()
            ),
        });
    }
}
