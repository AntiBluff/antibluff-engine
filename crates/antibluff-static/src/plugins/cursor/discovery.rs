//! Cursor plugin manifest discovery in Cursor's resolution order.

use super::CursorPlugin;
use crate::plugins::{depth, read_json};
use antibluff_core::ExtractedArtifact;
use serde_json::Value;

/// The plugin manifests Cursor actually loads, in Cursor's own resolution order:
///
/// 1. a root `.cursor-plugin/marketplace.json` names plugin `source` directories; each
///    source resolves to `{dir}/.cursor-plugin/plugin.json` or `{dir}/plugin.json`, and the
///    plugin's declared paths resolve *within* that directory (a marketplace repo packages
///    each plugin in a subdirectory);
/// 2. a single-plugin repo: root `.cursor-plugin/plugin.json` (Cursor format), or a root
///    `plugin.json` matching the Agent Plugins shape;
/// 3. a mispackaged repo: the shallowest `.cursor-plugin/plugin.json` anywhere.
///
/// Foreign agent-format copies vendored into the tree (`.claude-plugin/`,
/// `.antigravity-plugin/`) are never loaded by Cursor and are ignored unless a marketplace
/// entry explicitly points at them.
pub(super) fn collect_cursor_plugins(
    artifact: &ExtractedArtifact,
) -> (Vec<CursorPlugin>, Vec<String>) {
    let mut plugins: Vec<CursorPlugin> = Vec::new();
    let mut missing_sources: Vec<String> = Vec::new();

    let read = |rel: &str| -> Option<Value> {
        artifact
            .files
            .iter()
            .find(|f| f.relative_path == rel)
            .and_then(read_json)
    };

    // 1. Multi-plugin marketplace repository.
    if let Some(market) = read(".cursor-plugin/marketplace.json") {
        let plugin_root = market
            .get("metadata")
            .and_then(|m| m.get("pluginRoot"))
            .and_then(|p| p.as_str())
            .map(|p| {
                p.trim()
                    .trim_start_matches("./")
                    .trim_end_matches('/')
                    .to_string()
            })
            .unwrap_or_default();
        let entries = market
            .get("plugins")
            .and_then(|p| p.as_array())
            .map(|a| a.as_slice())
            .unwrap_or(&[]);
        for entry in entries.iter().take(32) {
            let name = entry.get("name").and_then(|n| n.as_str()).unwrap_or("?");
            let source = entry
                .get("source")
                .and_then(|s| s.as_str())
                .or_else(|| {
                    entry
                        .get("source")
                        .and_then(|s| s.get("path"))
                        .and_then(|p| p.as_str())
                })
                .map(|s| s.trim().trim_start_matches("./").trim_end_matches('/'));
            let Some(source) = source.filter(|s| !s.is_empty()) else {
                continue;
            };
            let dir = if plugin_root.is_empty() {
                source.to_string()
            } else {
                format!("{}/{}", plugin_root, source)
            };
            let cursor_manifest = format!("{}/.cursor-plugin/plugin.json", dir);
            let root_manifest = format!("{}/plugin.json", dir);
            let manifest_rel = if let Some(doc) = read(&cursor_manifest) {
                Some((doc, cursor_manifest))
            } else {
                read(&root_manifest).map(|doc| (doc, root_manifest))
            };
            match manifest_rel {
                Some((doc, path)) => plugins.push(CursorPlugin {
                    doc,
                    path,
                    root: dir,
                }),
                None => missing_sources.push(format!("{} ({})", name, dir)),
            }
        }
        return (plugins, missing_sources);
    }

    // 2. Single-plugin repository.
    if let Some(doc) = read(".cursor-plugin/plugin.json") {
        plugins.push(CursorPlugin {
            doc,
            path: ".cursor-plugin/plugin.json".to_string(),
            root: String::new(),
        });
        return (plugins, missing_sources);
    }
    if let Some(doc) = read("plugin.json") {
        if antibluff_core::is_agent_plugin_manifest(&doc) {
            plugins.push(CursorPlugin {
                doc,
                path: "plugin.json".to_string(),
                root: String::new(),
            });
            return (plugins, missing_sources);
        }
    }

    // 3. Mispackaged repository: shallowest `.cursor-plugin/plugin.json`.
    let mut candidates: Vec<&antibluff_core::ArtifactFile> = artifact
        .files
        .iter()
        .filter(|f| f.relative_path.ends_with("/.cursor-plugin/plugin.json"))
        .collect();
    candidates.sort_by_key(|f| depth(&f.relative_path));
    if let Some(f) = candidates.first() {
        if let Some(doc) = read_json(f) {
            let root = f
                .relative_path
                .trim_end_matches("/.cursor-plugin/plugin.json")
                .to_string();
            plugins.push(CursorPlugin {
                doc,
                path: f.relative_path.clone(),
                root,
            });
        }
    }
    (plugins, missing_sources)
}
