//! Lifecycle hook inspection for `package.json` (`scripts`).

use super::super::{find_line_number, ManifestAnalysisOutput, NATIVE_BUILD_HOOK_SUFFIX};
use super::hook_classify::classify_lifecycle_hook;
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use serde_json::Value;

const LIFECYCLE_HOOKS: &[&str] = &[
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "preuninstall",
    "postuninstall",
];

pub(super) fn inspect_lifecycle_hooks(
    relative_path: &str,
    text: &str,
    clean_text: &str,
    doc: &Value,
    is_vscode_ext: bool,
    out: &mut ManifestAnalysisOutput,
) {
    let Some(scripts) = doc.get("scripts").and_then(Value::as_object) else {
        return;
    };
    let is_nested_node_module =
        relative_path.contains("/node_modules/") || relative_path.starts_with("node_modules/");

    for (raw_hook_key, cmd_val) in scripts {
        let hook_lower = raw_hook_key.to_ascii_lowercase();
        let Some(&hook) = LIFECYCLE_HOOKS.iter().find(|&&h| h == hook_lower) else {
            continue;
        };
        if is_nested_node_module && matches!(hook, "prepare" | "prepublish") {
            continue;
        }
        let Some(cmd) = cmd_val.as_str() else {
            continue;
        };

        let cls = classify_lifecycle_hook(hook, cmd, scripts, doc);

        // `prepare` and `prepublish` only run during local git development/packaging unless they
        // contain a high-risk command; similarly, VS Code `.vsix` extensions never run npm
        // lifecycle hooks during `.vsix` installation.
        if is_vscode_ext || (matches!(hook, "prepare" | "prepublish") && !cls.is_high_risk_cmd) {
            continue;
        }
        if cls.skip_benign {
            continue;
        }

        let declares_dep_confusion_poc = matches!(hook, "preinstall" | "install" | "postinstall")
            && {
                let m = clean_text.to_ascii_lowercase();
                m.contains("dependency-confusion") || m.contains("dependency confusion")
            };

        let severity = if cls.publish_time_local_build {
            Severity::Medium
        } else if cls.is_high_risk_cmd {
            Severity::Critical
        } else if cls.is_indirect_or_evasive_hook || declares_dep_confusion_poc {
            Severity::High
        } else {
            Severity::Medium
        };

        // Avoid stacking multiple Medium lifecycle hook notices from the same package.json
        if severity == Severity::Medium
            && out
                .findings
                .iter()
                .any(|f| f.rule_id == "MANIFEST-NPM-HOOK-001" && f.severity == Severity::Medium)
        {
            continue;
        }

        let resolved_suffix = if cls.resolved_sub_cmds.is_empty() {
            String::new()
        } else {
            format!(" (resolves to `{}`)", cls.resolved_sub_cmds.join(" ; "))
        };
        let line = find_line_number(text, hook);

        out.findings.push(Finding {
            rule_id: "MANIFEST-NPM-HOOK-001".to_string(),
            title: if cls.publish_time_local_build {
                format!("npm '{hook}' Publish-Time Build Hook (local sources only)")
            } else if cls.is_native_toolchain_hook && !cls.is_high_risk_cmd {
                format!("npm '{hook}' Lifecycle Hook Execution{NATIVE_BUILD_HOOK_SUFFIX}")
            } else {
                format!("npm '{hook}' Lifecycle Hook Execution")
            },
            description: if cls.publish_time_local_build {
                format!(
                    "Package defines a '{hook}' hook that builds local sources at publish time: `{cmd}`{resolved_suffix}. It does not run when a consumer installs the published registry tarball; it runs on the developer's machine at publish and on direct git-URL installs."
                )
            } else {
                format!(
                    "Package defines an automatic '{hook}' script that executes during `npm install`: `{cmd}`{resolved_suffix}"
                )
            },
            severity,
            confidence: if cls.publish_time_local_build {
                Confidence::Medium
            } else {
                Confidence::High
            },
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: line,
            end_line: line,
            evidence_snippet: Some(format!("\"{hook}\": \"{cmd}\"")),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Install with `--ignore-scripts` and inspect all scripts referenced by lifecycle hooks."
                    .to_string(),
            ),
        });

        // A publish-time local build never runs at consumer install: there is nothing
        // for the behavioural auditor to judge about it, so it produces no audit slice.
        if cls.publish_time_local_build {
            continue;
        }

        let mut slice_code = format!("// package.json scripts.{hook}\n\"{hook}\": \"{cmd}\"");
        if !cls.resolved_sub_cmds.is_empty() {
            slice_code.push_str(&format!(
                "\n// Resolved chained scripts: {}",
                cls.resolved_sub_cmds.join(" | ")
            ));
        }

        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("npm-hook-{relative_path}-{hook}"),
            file_path: relative_path.to_string(),
            language: "json".to_string(),
            trigger_reason: format!("npm lifecycle hook '{hook}'"),
            sources: vec![format!("scripts.{hook}")],
            sinks: vec!["shell_execution".to_string()],
            start_line: line.unwrap_or(1),
            end_line: line.unwrap_or(1),
            code: slice_code,
        });
    }
}
