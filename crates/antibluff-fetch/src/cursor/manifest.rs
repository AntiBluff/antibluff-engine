use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PluginFormat {
    Cursor,
    AgentPlugins,
    Marketplace,
}

pub(super) struct PluginManifest {
    pub(super) format: PluginFormat,
    pub(super) doc: Value,
}

/// The plugin manifest of an unpacked repository, preferring the per-plugin manifest over a
/// multi-plugin marketplace manifest.
pub(super) fn read_plugin_manifest(dir: &Path) -> Option<PluginManifest> {
    let read = |rel: &str| -> Option<Value> {
        let text = fs::read_to_string(dir.join(rel)).ok()?;
        serde_json::from_str(&text).ok()
    };
    if let Some(doc) = read(".cursor-plugin/plugin.json") {
        return Some(PluginManifest {
            format: PluginFormat::Cursor,
            doc,
        });
    }
    if let Some(doc) = read("plugin.json") {
        if antibluff_core::is_agent_plugin_manifest(&doc) {
            return Some(PluginManifest {
                format: PluginFormat::AgentPlugins,
                doc,
            });
        }
    }
    if let Some(doc) = read(".cursor-plugin/marketplace.json") {
        return Some(PluginManifest {
            format: PluginFormat::Marketplace,
            doc,
        });
    }
    None
}

pub(super) fn populate_manifest_metadata(
    plugin: PluginManifest,
    fallback_repo: &str,
    fallback_version: &str,
    metadata: &mut BTreeMap<String, Value>,
) -> (String, String) {
    metadata.insert(
        "cursor_plugin_format".to_string(),
        Value::String(
            match plugin.format {
                PluginFormat::Cursor => "cursor-plugin",
                PluginFormat::AgentPlugins => "agent-plugins",
                PluginFormat::Marketplace => "marketplace-repo",
            }
            .to_string(),
        ),
    );
    let doc = plugin.doc;
    let resolved_name = doc
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_repo)
        .to_string();
    let resolved_version = doc
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_version)
        .to_string();
    metadata.insert(
        "plugin_name".to_string(),
        Value::String(resolved_name.clone()),
    );
    if let Some(ver) = doc.get("version").and_then(Value::as_str) {
        metadata.insert("plugin_version".to_string(), Value::String(ver.to_string()));
    }
    if let Some(author) = doc
        .get("author")
        .and_then(|a| a.as_str().or_else(|| a.get("name").and_then(Value::as_str)))
    {
        metadata.insert(
            "plugin_author".to_string(),
            Value::String(author.to_string()),
        );
    }
    if let Some(repo_url) = doc.get("repository").and_then(Value::as_str) {
        metadata.insert(
            "plugin_repository".to_string(),
            Value::String(repo_url.to_string()),
        );
    }
    if let Some(home) = doc.get("homepage").and_then(Value::as_str) {
        metadata.insert(
            "plugin_homepage".to_string(),
            Value::String(home.to_string()),
        );
    }
    if let Some(desc) = doc.get("description").and_then(Value::as_str) {
        metadata.insert(
            "plugin_description".to_string(),
            Value::String(desc.to_string()),
        );
    }
    metadata.insert("manifest".to_string(), doc);
    (resolved_name, resolved_version)
}
