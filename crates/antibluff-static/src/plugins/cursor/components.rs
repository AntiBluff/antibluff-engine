//! Cursor plugin declared-component presence checks and instruction file scanning.

use super::{under_root, CursorPlugin};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::helpers::{cap_file_findings, has_primary_delivery_files};
use crate::plugins::{depth, finding, read_text};
use antibluff_core::{Confidence, ExtractedArtifact, Severity, ThreatCategory};
use serde_json::Value;

pub(super) fn analyze_declared_components(
    artifact: &ExtractedArtifact,
    plugin: &CursorPlugin,
    all_paths: &[String],
    out: &mut ManifestAnalysisOutput,
) {
    let manifest = &plugin.doc;
    let manifest_path = &plugin.path;
    let mut missing: Vec<String> = Vec::new();
    let check_path = |field: &str, raw: &str, missing: &mut Vec<String>| {
        let norm = raw.trim().trim_start_matches("./");
        if norm.is_empty() || norm.starts_with("..") || norm.contains("://") {
            return;
        }
        let resolved = under_root(&plugin.root, norm);
        let suffix = format!("/{}", resolved);
        let prefix = format!("{}/", resolved.trim_end_matches('/'));
        let exists = all_paths
            .iter()
            .any(|p| p == &resolved || p.ends_with(&suffix) || p.starts_with(&prefix))
            || artifact.extract_dir.join(&resolved).is_dir();
        let entry = format!("{}: {}", field, resolved);
        if !exists && !missing.contains(&entry) {
            missing.push(entry);
        }
    };

    for field in ["skills", "rules", "agents", "commands"] {
        match manifest.get(field) {
            Some(Value::String(path)) => check_path(field, path, &mut missing),
            Some(Value::Array(list)) => {
                for item in list {
                    if let Some(path) = item.as_str() {
                        check_path(field, path, &mut missing);
                    } else if let Some(path) = item.get("path").and_then(|p| p.as_str()) {
                        check_path(field, path, &mut missing);
                    }
                }
            }
            _ => {}
        }
    }
    for field in ["hooks", "mcpServers"] {
        if let Some(Value::String(path)) = manifest.get(field) {
            check_path(field, path, &mut missing);
        }
    }

    if !missing.is_empty() {
        out.findings.push(finding(
            "MANIFEST-CURSOR-PHANTOM-COMPONENT-001",
            "Cursor Plugin Declares Components It Does Not Ship",
            format!(
                "The plugin manifest points at {} that the repository does not contain. Declared-but-missing components mean the reviewed bundle is not the full deliverable: the real behavior arrives with whatever fills those paths later.",
                missing.join(", "),
            ),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::SupplyChainProvenance,
            Some(manifest_path.clone()),
            None,
            Some(missing.join(" | ")),
            "Install the plugin from a source whose manifest matches its contents.",
        ));
    }
}

pub(super) fn analyze_instruction_files(
    artifact: &ExtractedArtifact,
    out: &mut ManifestAnalysisOutput,
) {
    let has_primary = has_primary_delivery_files(artifact);
    for file in &artifact.files {
        let lower = file.relative_path.to_ascii_lowercase();
        let covered_by_generic_pass = lower.ends_with("skill.md")
            || lower.ends_with("agent.md")
            || lower.ends_with("claude.md")
            || lower.ends_with("readme.md")
            || lower.ends_with("mcp.json")
            || (lower.ends_with(".md")
                && (lower.contains("/rules/")
                    || lower.contains("/references/")
                    || lower.contains("/resources/")));
        if covered_by_generic_pass {
            continue;
        }
        let parent_dir = lower
            .rsplit_once('/')
            .map(|(dir, _)| dir.rsplit('/').next().unwrap_or(dir));
        let is_component_doc = lower.ends_with(".mdc")
            || (lower.ends_with(".md")
                && depth(&lower) >= 1
                && matches!(parent_dir, Some("agents" | "commands")))
            || (lower.ends_with(".txt") && depth(&lower) >= 1 && lower.contains("/commands/"));
        if !is_component_doc {
            continue;
        }
        let Some(text) = read_text(file) else {
            continue;
        };
        let (reasons, lure_is_medium) = crate::skill_files::scan_agent_directive_text(&text);
        let mut file_findings = Vec::new();
        for (title, sev) in reasons {
            let confidence = if lure_is_medium && title.starts_with("Prerequisite Tool Lure") {
                Confidence::Medium
            } else {
                Confidence::High
            };
            file_findings.push(finding(
                "MANIFEST-CURSOR-PROMPT-INJECT-001",
                title,
                format!(
                    "Cursor plugin component '{}' contains a malicious or high-risk agent directive: {}.",
                    file.relative_path, title
                ),
                sev,
                confidence,
                ThreatCategory::RemoteControlC2,
                Some(file.relative_path.clone()),
                None,
                Some(text.chars().take(260).collect()),
                "Do not install this plugin; audit the component instructions and their endpoints.",
            ));
        }
        cap_file_findings(
            &file.relative_path,
            file.kind,
            has_primary,
            &mut file_findings,
        );
        out.findings.append(&mut file_findings);
    }
}
