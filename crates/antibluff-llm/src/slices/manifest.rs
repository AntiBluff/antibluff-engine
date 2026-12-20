//! Manifest metadata extraction for project context.

use antibluff_core::{Ecosystem, ExtractedArtifact};
use serde_json::Value;
use std::fs;

pub(super) fn extract_manifest_fields(
    ecosystem: Ecosystem,
    artifact: &ExtractedArtifact,
) -> (String, String, String) {
    let mut description = String::new();
    let mut publisher_or_author = String::new();
    let mut repository_url = String::new();

    for f in &artifact.files {
        let rel = f.relative_path.as_str();
        if rel.contains("package_info-") || rel.contains("/node_modules/") {
            continue;
        }
        if rel.ends_with("package.json") && description.is_empty() {
            let Ok(raw) = fs::read_to_string(&f.absolute_path) else {
                continue;
            };
            let Ok(doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
                continue;
            };
            if let Some(d) = doc.get("description").and_then(Value::as_str) {
                description = d.trim().to_string();
            }
            if let Some(p) = doc.get("publisher").and_then(Value::as_str).or_else(|| {
                doc.get("author")
                    .and_then(|a| a.as_str().or_else(|| a.get("name").and_then(Value::as_str)))
            }) {
                publisher_or_author = p.trim().to_string();
            }
            if let Some(r) = doc
                .get("repository")
                .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(Value::as_str)))
            {
                repository_url = r.trim().to_string();
            }
        } else if rel.ends_with("manifest.json")
            && description.is_empty()
            && matches!(
                ecosystem,
                Ecosystem::ObsidianPlugin | Ecosystem::FigmaPlugin | Ecosystem::LocalPath
            )
        {
            let Ok(raw) = fs::read_to_string(&f.absolute_path) else {
                continue;
            };
            let Ok(doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
                continue;
            };
            if antibluff_core::plugin_ecosystem_from_manifest_json(&doc).is_some() {
                if let Some(d) = doc.get("description").and_then(Value::as_str) {
                    description = d.trim().to_string();
                }
                if let Some(a) = doc.get("author").and_then(Value::as_str) {
                    publisher_or_author = a.trim().to_string();
                }
                if let Some(u) = doc
                    .get("authorUrl")
                    .or_else(|| doc.get("fundingUrl"))
                    .and_then(Value::as_str)
                {
                    repository_url = u.trim().to_string();
                }
            }
        } else if (rel.ends_with("METADATA") || rel.ends_with("PKG-INFO")) && description.is_empty()
        {
            let Ok(raw) = fs::read_to_string(&f.absolute_path) else {
                continue;
            };
            for line in raw.lines() {
                if let Some(s) = line.strip_prefix("Summary:").map(str::trim) {
                    if !s.is_empty() && s != "UNKNOWN" && description.is_empty() {
                        description = s.to_string();
                    }
                } else if let Some(a) = line.strip_prefix("Author:").map(str::trim) {
                    if !a.is_empty() && a != "UNKNOWN" && publisher_or_author.is_empty() {
                        publisher_or_author = a.to_string();
                    }
                } else if let Some(h) = line.strip_prefix("Home-page:").map(str::trim) {
                    if !h.is_empty() && h != "UNKNOWN" && repository_url.is_empty() {
                        repository_url = h.to_string();
                    }
                }
            }
        }
    }

    (description, publisher_or_author, repository_url)
}
