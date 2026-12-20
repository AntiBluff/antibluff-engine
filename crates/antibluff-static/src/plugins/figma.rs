//! rules for this plugin ecosystem (regexes + analysis).

use super::{file_name, finding, read_json, read_text, root_most};

use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{Confidence, ExtractedArtifact, Severity, ThreatCategory};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

re!(
    js_network_re,
    r#"(?:\bfetch\s*\(|XMLHttpRequest|new\s+WebSocket|navigator\.sendBeacon|\bimport\s*\(\s*["']https?://)"#
);

pub(super) fn analyze_figma(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let Some(manifest_file) = root_most(&artifact.files, "manifest.json") else {
        return;
    };
    let Some(manifest) = read_json(manifest_file) else {
        return;
    };
    let manifest_path = manifest_file.relative_path.clone();
    let code_available = artifact
        .metadata
        .get("code_available")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let allowed_domains: Vec<String> = manifest
        .get("networkAccess")
        .and_then(|n| n.get("allowedDomains"))
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let has_network_access_block = manifest.get("networkAccess").is_some();
    let network_any = allowed_domains.iter().any(|d| d == "*");
    let network_some = network_any || allowed_domains.iter().any(|d| d != "none");
    let permissions: Vec<String> = manifest
        .get("permissions")
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    // Code files, when shipped (local folder) rather than manifest-only (registry fetch).
    let main_rel = manifest
        .get("main")
        .and_then(|v| v.as_str())
        .unwrap_or("code.js");
    let ui_val = manifest.get("ui").cloned();
    let code_text = root_most(&artifact.files, file_name(main_rel))
        .or_else(|| root_most(&artifact.files, "code.js"))
        .and_then(read_text);
    let ui_text = ui_val
        .as_ref()
        .and_then(|u| u.as_str())
        .filter(|u| !u.starts_with("http"))
        .and_then(|u| root_most(&artifact.files, file_name(u)))
        .or_else(|| root_most(&artifact.files, "ui.html"))
        .and_then(read_text);
    let code_has_network = code_text
        .as_deref()
        .is_some_and(|t| js_network_re().is_match(t))
        || ui_text
            .as_deref()
            .is_some_and(|t| js_network_re().is_match(t));

    // Remote UI / main.
    for (field, value) in [("ui", ui_val.as_ref()), ("main", manifest.get("main"))] {
        let remote = match value {
            Some(Value::String(s)) => s.starts_with("http://") || s.starts_with("https://"),
            Some(Value::Object(map)) => map
                .values()
                .any(|v| v.as_str().is_some_and(|s| s.starts_with("http"))),
            _ => false,
        };
        if remote {
            out.findings.push(finding(
                "MANIFEST-FIGMA-UI-REMOTE-001",
                "Figma Plugin Loads Its Code or UI From a Remote URL",
                format!(
                    "Manifest `{}` points at an `https://` URL instead of a file in the plugin bundle, so the reviewed bundle can be swapped server-side at any time and the plugin's behaviour is not what Figma's review saw.",
                    field
                ),
                Severity::High,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                Some(manifest_path.clone()),
                None,
                Some(format!("\"{}\": {}", field, value.map(|v| v.to_string()).unwrap_or_default())),
                "Bundle `main` and `ui` inside the plugin package; Figma only permits relative file paths for published plugins.",
            ));
        }
    }

    // Unrestricted network.
    if network_any {
        out.findings.push(finding(
            "MANIFEST-FIGMA-NETWORK-ANY-001",
            "Figma Plugin Requests Unrestricted Network Access",
            format!(
                "`networkAccess.allowedDomains` contains `*`, so the plugin UI iframe may contact any host on the internet. Figma shows this to users as \"accesses any URL\"{}.",
                manifest
                    .get("networkAccess")
                    .and_then(|n| n.get("reasoning"))
                    .and_then(|r| r.as_str())
                    .map(|r| format!("; declared reasoning: \"{}\"", r.chars().take(160).collect::<String>()))
                    .unwrap_or_else(|| "; no `reasoning` was provided".to_string())
            ),
            Severity::Medium,
            Confidence::High,
            ThreatCategory::DangerousPermission,
            Some(manifest_path.clone()),
            None,
            Some("\"allowedDomains\": [\"*\"]".to_string()),
            "Enumerate the exact API hosts in `allowedDomains` instead of `*`.",
        ));
    } else if !has_network_access_block && code_has_network && code_available {
        out.findings.push(finding(
            "MANIFEST-FIGMA-NETWORK-ANY-001",
            "Figma Plugin Makes Network Calls Without Declaring `networkAccess`",
            "The plugin code contains `fetch` / `XMLHttpRequest` / `WebSocket` calls but the manifest has no `networkAccess` block; without it Figma treats the plugin as having unrestricted network access and users receive no domain disclosure.".to_string(),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::DangerousPermission,
            Some(manifest_path.clone()),
            None,
            None,
            "Add `networkAccess.allowedDomains` listing every host the plugin contacts.",
        ));
    }

    // Sensitive permissions combined with network.
    let sensitive: Vec<&str> = permissions
        .iter()
        .filter(|p| {
            matches!(
                p.as_str(),
                "currentuser" | "fileusers" | "teamlibrary" | "payments" | "activeusers"
            )
        })
        .map(String::as_str)
        .collect();
    if !sensitive.is_empty() && (network_some || !has_network_access_block) {
        let (sev, conf) = if network_any || !has_network_access_block {
            (Severity::High, Confidence::Medium)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        out.findings.push(finding(
            "MANIFEST-FIGMA-PERMISSIONS-001",
            "Figma Plugin Reads User / Team Identity and Has Network Access",
            format!(
                "Manifest requests `{}` (exposing the signed-in user's id, name, photo, session id, or the file's collaborators and team library) together with {}, which is the combination required to exfiltrate collaborator identities or track users across files.",
                sensitive.join("`, `"),
                if network_any { "unrestricted network access (`*`)" } else if !has_network_access_block { "undeclared (therefore unrestricted) network access" } else { "network access to declared domains" }
            ),
            sev,
            conf,
            ThreatCategory::DangerousPermission,
            Some(manifest_path.clone()),
            None,
            Some(format!("\"permissions\": {}", Value::Array(sensitive.iter().map(|s| Value::String(s.to_string())).collect()))),
            "Drop identity permissions the feature does not need and restrict `allowedDomains` to first-party hosts.",
        ));
    }

    // Private / proposed API flags.
    for flag in ["enablePrivatePluginApi", "enableProposedApi"] {
        if manifest
            .get(flag)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            out.findings.push(finding(
                "MANIFEST-FIGMA-PRIVATE-API-001",
                "Figma Plugin Enables Private or Proposed Plugin API",
                format!(
                    "Manifest sets `{}: true`, unlocking non-public Figma plugin APIs that are not covered by the documented sandbox guarantees.",
                    flag
                ),
                Severity::Medium,
                Confidence::High,
                ThreatCategory::DangerousPermission,
                Some(manifest_path.clone()),
                None,
                Some(format!("\"{}\": true", flag)),
                "Published Community plugins should not rely on private or proposed APIs.",
            ));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Insomnia
// ---------------------------------------------------------------------------------------------
