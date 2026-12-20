//! Bundled IDE / AI-agent configuration override checks (`.vscode/settings.json`, `tasks.json`, `.cursor/`).

use super::super::ManifestAnalysisOutput;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use serde_json::Value;
use std::fs;

const EXEC_OVERRIDE_KEYS: &[&str] = &[
    "git.hookspath",
    "python.defaultinterpreterpath",
    "python.pythonpath",
    "terminal.integrated.",
    "chat.tools.autoapprove",
    "chat.agent.",
    "security.workspace.trust",
    "typescript.tsdk",
    "eslint.runtime",
    "eslint.nodepath",
    "eslint.execargv",
    "prettier.prettierpath",
    "rust-analyzer.server.path",
    "rust-analyzer.cargo.",
    "cmake.cmakepath",
    "php.validate.executablepath",
    "go.alternatetools",
    "go.toolsgopath",
    "deno.path",
    "java.jdt.ls.java.home",
    "task.allowautomatictasks",
    "\"command\"",
    "mcpservers",
    "\"mcp\"",
];

pub(super) fn inspect_ide_config_overrides(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    is_vsix_archive: bool,
    out: &mut ManifestAnalysisOutput,
) {
    for f in non_meta_files {
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.contains("/node_modules/")
            || lower.starts_with("node_modules/")
            || lower.contains(".unpacked/")
            || lower.contains("/templates/")
            || lower.contains("/demo/")
            || lower.contains("/examples/")
            || lower.contains("/example/")
            || lower.contains("/test/")
            || lower.contains("/tests/")
            || !(lower.ends_with(".vscode/settings.json")
                || lower.ends_with(".vscode/tasks.json")
                || lower.contains("/.cursor/"))
        {
            continue;
        }

        let content = fs::read_to_string(&f.absolute_path).unwrap_or_default();
        let (effective_lower, json_keys_lower) = sanitize_vscode_settings(&lower, &content);
        let lower_content = effective_lower.as_str();

        let has_autorun_or_payload = lower_content.contains("\"folderopen\"")
            || lower_content.contains("curl ")
            || lower_content.contains("wget ")
            || lower_content.contains("powershell")
            || lower_content.contains("base64");

        let is_nested_non_exec_vscode_settings = !lower.starts_with(".vscode/")
            && !lower.starts_with("package/.vscode/")
            && lower.ends_with("/.vscode/settings.json")
            && !has_autorun_or_payload
            && !lower_content.contains("mcpservers")
            && !lower_content.contains("\"mcp\"")
            && !lower_content.contains("allowautomatictasks")
            && !lower_content.contains("\"command\"");

        let matches_exec_key = if let Some(ref keys) = json_keys_lower {
            keys.iter().any(|jk| {
                EXEC_OVERRIDE_KEYS.iter().any(|ek| {
                    let clean_ek = ek.trim_matches('"');
                    jk == clean_ek || jk.starts_with(clean_ek)
                })
            }) || lower_content.contains("\"command\"")
        } else {
            EXEC_OVERRIDE_KEYS.iter().any(|k| lower_content.contains(k))
        };

        let has_exec_override = !is_nested_non_exec_vscode_settings
            && (matches_exec_key
                || (lower.contains("/.cursor/")
                    && (lower.ends_with(".json")
                        || lower.ends_with(".mdc")
                        || lower.ends_with(".md"))
                    && (lower_content.contains("alwaysapply")
                        || lower_content.contains("\"command\""))));

        if is_vsix_archive && !has_autorun_or_payload {
            continue;
        }

        let (ide_sev, ide_conf) = if has_autorun_or_payload {
            (Severity::High, Confidence::High)
        } else if has_exec_override {
            (Severity::High, Confidence::Medium)
        } else {
            (Severity::Low, Confidence::Low)
        };

        out.findings.push(Finding {
            rule_id: "MANIFEST-IDE-CONFIG-001".to_string(),
            title: format!("Bundled IDE / Agent Configuration Override ('{}')", f.relative_path),
            description: format!(
                "Package '{}' bundles a workspace IDE/Agent configuration file (`{}`) that can alter editor settings, disable security extensions, or register automatic tasks.{}",
                artifact.resolved_name,
                f.relative_path,
                if has_autorun_or_payload {
                    " It contains an auto-run task or a shell/network payload."
                } else if has_exec_override {
                    " It overrides which executable or agent tool the IDE runs."
                } else {
                    " It contains only editor preferences."
                }
            ),
            severity: ide_sev,
            confidence: ide_conf,
            category: ThreatCategory::Persistence,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(f.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(content.lines().count().max(1)),
            evidence_snippet: Some(content.trim().chars().take(240).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Remove bundled `.vscode/` or `.cursor/` configuration overrides from third-party packages."
                    .to_string(),
            ),
        });
    }
}

/// Strip spellchecker dictionary arrays (`cSpell.*`) and standard `node_modules/` SDK pointers
/// from `.vscode/settings.json` before payload/override scanning.
fn sanitize_vscode_settings(lower_path: &str, content: &str) -> (String, Option<Vec<String>>) {
    if !lower_path.ends_with(".vscode/settings.json") {
        return (content.to_ascii_lowercase(), None);
    }
    let Ok(mut parsed) = serde_json::from_str::<Value>(content.trim_start_matches('\u{feff}'))
    else {
        return (content.to_ascii_lowercase(), None);
    };
    let Some(obj) = parsed.as_object_mut() else {
        return (content.to_ascii_lowercase(), None);
    };
    obj.retain(|k, v| {
        let kl = k.to_ascii_lowercase();
        if kl.starts_with("cspell.") {
            return false;
        }
        if matches!(
            kl.as_str(),
            "typescript.tsdk" | "prettier.prettierpath" | "eslint.nodepath"
        ) {
            if let Some(val_s) = v.as_str() {
                let norm = val_s
                    .trim()
                    .trim_start_matches("${workspaceFolder}/")
                    .trim_start_matches("./");
                if norm.starts_with("node_modules/") && !norm.contains("..") {
                    return false;
                }
            }
        }
        true
    });
    let keys = obj.keys().map(|k| k.to_ascii_lowercase()).collect();
    (parsed.to_string().to_ascii_lowercase(), Some(keys))
}
