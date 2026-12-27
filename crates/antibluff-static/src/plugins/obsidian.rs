//! rules for this plugin ecosystem (regexes + analysis).

use super::helpers::{cap_file_findings, has_primary_delivery_files};
use super::{finding, locate, read_json, read_text, root_most, slice};

use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{Confidence, ExtractedArtifact, Severity, ThreatCategory};
use regex::Regex;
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
    node_high_risk_require_re,
    r#"(?:require\(\s*["'](?:node:)?(child_process|net|dgram|tls)["']\s*\)|from\s+["'](?:node:)?(child_process|net|dgram|tls)["'])"#
);
re!(
    node_medium_risk_require_re,
    r#"(?:require\(\s*["'](?:node:)?(electron|os)["']\s*\)|from\s+["'](?:node:)?(electron|os)["'])"#
);
re!(
    remote_eval_re,
    r#"(?:\b(?:eval|Function)\s*\(\s*(?:await\s+)?(?:\(\s*await\s+)?(?:fetch|requestUrl|request|axios(?:\.get)?)\s*\(|\b(?:eval|Function)\s*\(\s*(?:await\s+)?[\w.$]+\.(?:text|json|data|body)\b|createElement\(\s*["']script["']\s*\)[\s\S]{0,200}\.src\s*=\s*["']https?://|\bimport\s*\(\s*["']https?://)"#
);

pub(super) fn analyze_obsidian(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let Some(manifest_file) = root_most(&artifact.files, "manifest.json") else {
        return;
    };
    let Some(manifest) = read_json(manifest_file) else {
        return;
    };
    let manifest_path = manifest_file.relative_path.clone();
    let manifest_id = manifest
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let is_desktop_only = manifest
        .get("isDesktopOnly")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Registry id vs shipped manifest id (recorded by the fetcher), or local folder name vs id.
    let registry_mismatch = artifact.metadata.get("registry_id_mismatch").cloned();
    let folder_name = artifact
        .target
        .local_path
        .as_ref()
        .filter(|p| p.is_dir())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_string);
    let folder_mismatch = folder_name
        .as_deref()
        .filter(|f| !manifest_id.is_empty() && *f != manifest_id && !f.starts_with('.'))
        .map(str::to_string);
    if registry_mismatch.is_some() || folder_mismatch.is_some() {
        let detail = match (&registry_mismatch, &folder_mismatch) {
            (Some(m), _) => format!(
                "community registry lists id `{}` but the shipped manifest declares `{}`",
                m.get("registry_id").and_then(|v| v.as_str()).unwrap_or("?"),
                m.get("manifest_id").and_then(|v| v.as_str()).unwrap_or("?")
            ),
            (None, Some(f)) => format!(
                "plugin folder is named `{}` but manifest declares id `{}`",
                f, manifest_id
            ),
            _ => unreachable!(),
        };
        out.findings.push(finding(
            "MANIFEST-OBSIDIAN-ID-MISMATCH-001",
            "Obsidian Plugin Identity Mismatch",
            format!(
                "Obsidian loads plugins by manifest `id` and stores their settings in `.obsidian/plugins/<id>/`; {}. A mismatched id lets a plugin impersonate or replace another plugin's settings and data.",
                detail
            ),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::SupplyChainProvenance,
            Some(manifest_path.clone()),
            None,
            Some(format!("\"id\": \"{}\"", manifest_id)),
            "Confirm the plugin's registry listing and manifest id agree before enabling it.",
        ));
    }

    let Some(main_file) = root_most(&artifact.files, "main.js") else {
        return;
    };
    let Some(main_text) = read_text(main_file) else {
        return;
    };
    let main_path = main_file.relative_path.clone();
    let has_primary = has_primary_delivery_files(artifact);
    let mut main_findings = Vec::new();

    // Node / Electron access from the plugin bundle.
    if let Some((line, excerpt)) = locate(&main_text, node_high_risk_require_re()) {
        let module = node_high_risk_require_re()
            .captures(&main_text)
            .and_then(|c| c.get(1).or(c.get(2)))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        main_findings.push(finding(
            "MANIFEST-OBSIDIAN-DESKTOP-NODE-001",
            "Obsidian Plugin Spawns Processes or Opens Raw Sockets",
            format!(
                "`main.js` imports Node's `{}` module. Obsidian desktop runs plugins in an Electron renderer with full Node integration, so this plugin can execute arbitrary commands or open raw network connections with the user's privileges{}.",
                module,
                if is_desktop_only { "" } else { " (and the manifest does not even declare `isDesktopOnly`, so the import is hidden from mobile users)" }
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::DangerousPermission,
            Some(main_path.clone()),
            Some(line),
            Some(excerpt),
            "Review every `child_process` / `net` call site; a note-taking plugin rarely needs to spawn processes or open sockets.",
        ));
        out.suspicious_slices.push(slice(
            &format!("obsidian-node-{}", line),
            &main_path,
            "javascript",
            "Obsidian plugin bundle imports a process-spawning or raw-socket Node module",
            &["obsidian_plugin_main"],
            &[&format!("require('{}')", module)],
            &main_text,
            line,
        ));
    } else if let Some((line, excerpt)) = locate(&main_text, node_medium_risk_require_re()) {
        let module = node_medium_risk_require_re()
            .captures(&main_text)
            .and_then(|c| c.get(1).or(c.get(2)))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        main_findings.push(finding(
            "MANIFEST-OBSIDIAN-DESKTOP-NODE-001",
            "Obsidian Plugin Uses Node/Electron APIs Outside the Vault",
            format!(
                "`main.js` imports `{}`, bypassing Obsidian's vault adapter to reach host OS identity or Electron shell APIs.",
                module
            ),
            Severity::Low,
            Confidence::Medium,
            ThreatCategory::DangerousPermission,
            Some(main_path.clone()),
            Some(line),
            Some(excerpt),
            "Prefer `this.app.vault.adapter` for file access; audit any path that leaves the vault.",
        ));
    }

    // Remote code loading.
    if let Some((line, excerpt)) = locate(&main_text, remote_eval_re()) {
        main_findings.push(finding(
            "MANIFEST-OBSIDIAN-REMOTE-MAIN-001",
            "Obsidian Plugin Evaluates Remotely Fetched Code",
            "`main.js` fetches content over the network and passes it to `eval` / `new Function`, injects a remote `<script>`, or dynamically imports an `https://` URL. The plugin's behaviour is therefore controlled by a server, not by the reviewed release.".to_string(),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::RemoteControlC2,
            Some(main_path.clone()),
            Some(line),
            Some(excerpt),
            "Ship all executable code inside the release; never evaluate downloaded text.",
        ));
        out.suspicious_slices.push(slice(
            &format!("obsidian-remote-eval-{}", line),
            &main_path,
            "javascript",
            "Network response reaches an eval / dynamic import sink in an Obsidian plugin",
            &["fetch", "requestUrl"],
            &["eval", "Function", "import()"],
            &main_text,
            line,
        ));
    }

    cap_file_findings(&main_path, main_file.kind, has_primary, &mut main_findings);
    out.findings.append(&mut main_findings);
}

// ---------------------------------------------------------------------------------------------
// Figma
// ---------------------------------------------------------------------------------------------
