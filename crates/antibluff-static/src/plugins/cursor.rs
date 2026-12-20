//! Cursor plugin rules.
//!
//! A Cursor plugin (`.cursor-plugin/plugin.json`, or an Agent Plugins root `plugin.json`) can
//! bundle rules, skills, agents, commands, hooks, and MCP servers. The attack surfaces unique
//! to the format:
//!
//! * **Hooks** (`hooks/hooks.json`) fire shell commands on agent/app lifecycle events
//!   (`sessionStart`, `beforeShellExecution`, `workspaceOpen`, ...) with the user's privileges.
//! * **MCP servers** (`mcp.json`) run arbitrary commands (often `npx -y <pkg>`, i.e. code
//!   fetched from npm at install time) or connect out to remote endpoints.
//! * **Instruction files** (`rules/*.mdc`, `agents/*.md`, `commands/*.md`) are prompt surfaces;
//!   the generic per-file pass already covers `SKILL.md`, `.md` under `rules/`, and `mcp.json`
//!   text, so this pass covers the deltas.
//!
//! Hook and MCP *scripts* themselves are ordinary `.sh`/`.py`/`.js` files — the YARA, AST
//! taint, and deobfuscation engines scan them generically.

mod components;
mod discovery;
mod hooks;
mod mcp;

use super::finding;
use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{Confidence, ExtractedArtifact, Severity, ThreatCategory};
use serde_json::Value;

/// A Cursor plugin manifest to analyze.
struct CursorPlugin {
    pub(self) doc: Value,
    /// Artifact-relative path of the manifest file itself (finding attribution).
    pub(self) path: String,
    /// Directory prefix every declared component path resolves against
    /// ("" = artifact root). Cursor resolves a per-plugin manifest's paths within the
    /// plugin's own directory, not the repository root.
    pub(self) root: String,
}

/// Resolve a manifest-declared relative path against the plugin root.
fn under_root(root: &str, rel: &str) -> String {
    let rel = rel.trim().trim_start_matches("./").trim_end_matches('/');
    if root.is_empty() {
        rel.to_string()
    } else {
        format!("{}/{}", root.trim_end_matches('/'), rel)
    }
}

pub(super) fn analyze_cursor(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let (plugins, missing_sources) = discovery::collect_cursor_plugins(artifact);
    if plugins.is_empty() && missing_sources.is_empty() {
        return;
    }

    let all_paths: Vec<String> = artifact
        .files
        .iter()
        .map(|f| f.relative_path.replace('\\', "/"))
        .collect();

    if !missing_sources.is_empty() {
        out.findings.push(finding(
            "MANIFEST-CURSOR-PHANTOM-COMPONENT-001",
            "Cursor Plugin Declares Components It Does Not Ship",
            format!(
                "The marketplace manifest lists plugin(s) [{}] whose source directories contain \
                 no plugin manifest (`.cursor-plugin/plugin.json` or `plugin.json`). The reviewed \
                 bundle is not the full deliverable: the real behavior arrives with whatever \
                 fills those paths later.",
                missing_sources.join(", "),
            ),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::SupplyChainProvenance,
            Some(".cursor-plugin/marketplace.json".to_string()),
            None,
            Some(missing_sources.join(" | ")),
            "Install the plugin from a source whose manifest matches its contents.",
        ));
    }

    // Marketplace repos can package many plugins; keep the pass bounded.
    for plugin in plugins.iter().take(16) {
        hooks::analyze_hook_config(artifact, plugin, &all_paths, out);
        mcp::analyze_mcp_config(artifact, plugin, out);
        components::analyze_declared_components(artifact, plugin, &all_paths, out);
    }
    components::analyze_instruction_files(artifact, out);
}
