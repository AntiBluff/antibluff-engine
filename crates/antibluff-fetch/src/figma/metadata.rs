//! Figma Community plugin metadata shaping (slim publishing metadata and artifact metadata map).

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

const PLUGIN_META_KEYS: [&str; 17] = [
    "id",
    "created_at",
    "publishing_status",
    "publishing_status_updated_at",
    "unpublished_at",
    "blocked_at",
    "install_count",
    "like_count",
    "unique_run_count",
    "editor_type",
    "is_widget",
    "profile_id",
    "org_id",
    "support_contact",
    "monetization_status",
    "third_party_m10n_status",
    "badges",
];

const VERSION_META_KEYS: [&str; 12] = [
    "id",
    "version",
    "name",
    "description",
    "tagline",
    "release_notes",
    "created_at",
    "creator_policy",
    "is_private",
    "code_path",
    "redirect_code_url",
    "user_id",
];

const ARTIFACT_PLUGIN_KEYS: [&str; 5] = [
    "publishing_status",
    "install_count",
    "support_contact",
    "created_at",
    "editor_type",
];

pub(super) fn build_version_timeline(versions: &Map<String, Value>) -> Vec<Value> {
    let mut rows: Vec<(&String, &Value)> = versions.iter().collect();
    rows.sort_by_key(|(k, _)| k.parse::<u64>().unwrap_or(0));
    rows.iter()
        .map(|(k, v)| {
            json!({
                "version_id": k,
                "version": v.get("version"),
                "created_at": v.get("created_at"),
            })
        })
        .collect()
}

/// Slim, stable copy of the publishing metadata (no signed thumbnail URLs).
pub(super) fn build_metadata_doc(
    plugin: &Value,
    version_obj: &Value,
    version_timeline: &[Value],
    api_url: &str,
) -> Value {
    let plugin_meta = pick_keys(plugin, &PLUGIN_META_KEYS);
    let version_meta = pick_keys(version_obj, &VERSION_META_KEYS);
    json!({
        "plugin": Value::Object(plugin_meta),
        "version": Value::Object(version_meta),
        "versions": version_timeline,
        "code_available": false,
        "fetched_from": api_url,
    })
}

pub(super) fn build_artifact_metadata(
    manifest: Value,
    plugin: &Value,
    version_obj: &Value,
    plugin_id: &str,
    version_id: &str,
    version_count: usize,
    version_timeline: &[Value],
) -> BTreeMap<String, Value> {
    let mut metadata = BTreeMap::new();
    metadata.insert("manifest".to_string(), manifest);
    metadata.insert(
        "figma_plugin_id".to_string(),
        Value::String(plugin_id.to_string()),
    );
    metadata.insert(
        "figma_version_id".to_string(),
        Value::String(version_id.to_string()),
    );
    metadata.insert("code_available".to_string(), Value::Bool(false));
    if let Some(cp) = version_obj.get("code_path") {
        metadata.insert("code_path".to_string(), cp.clone());
    }
    for key in ARTIFACT_PLUGIN_KEYS {
        if let Some(v) = plugin.get(key) {
            metadata.insert(key.to_string(), v.clone());
        }
    }
    if let Some(policy) = version_obj.get("creator_policy") {
        metadata.insert("creator_policy".to_string(), policy.clone());
    }
    if let Some(ts) = version_obj.get("created_at") {
        metadata.insert("published_at".to_string(), ts.clone());
    }
    metadata.insert(
        "version_count".to_string(),
        Value::Number(serde_json::Number::from(version_count as u64)),
    );
    if let Some(first) = version_timeline.first().and_then(|v| v.get("created_at")) {
        metadata.insert("first_published_at".to_string(), first.clone());
    }
    // Previous version is recorded for provenance context only; its code is not downloadable.
    if let Some(prev) = version_timeline
        .iter()
        .rev()
        .skip_while(|v| v.get("version_id").and_then(|x| x.as_str()) != Some(version_id))
        .nth(1)
    {
        if let Some(pv) = prev.get("version").and_then(|v| v.as_str()) {
            metadata.insert(
                "previous_version".to_string(),
                Value::String(pv.to_string()),
            );
        }
    }
    metadata
}

fn pick_keys(source: &Value, keys: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for &key in keys {
        if let Some(v) = source.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    out
}
