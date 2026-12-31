//! Raycast extension static rules (`MANIFEST-RAYCAST-*`).
//!
//! Raycast extensions execute in Node.js inside the signed `Raycast` macOS host app, which
//! commonly holds Accessibility, Clipboard, Screen Recording, and Full Disk Access permissions.
//! Rules correlate `package.json` commands/preferences with the TypeScript/JavaScript sources.

use super::{
    depth, file_name, finding, locate, locate_suspicious_endpoint, read_json, read_text, root_most,
    slice, strip_js_comments,
};
use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{
    ArtifactFile, Confidence, ExtractedArtifact, FileKind, Severity, ThreatCategory,
};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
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
    download_exec_re,
    r#"(?i)(?:(?:curl|wget)\s+[^\n|;&]{4,240}\|\s*(?:ba|z|da)?sh\b|base64\s+(?:-d|-D|--decode)\s*\|\s*(?:ba|z|da)?sh\b|osascript\s+-e\s+[^\n]{0,160}(?:curl|wget|do\s+shell\s+script[^\n]{0,80}\|\s*(?:ba|z)?sh))"#
);
re!(
    raycast_exec_re,
    r#"(?:require\(\s*["'](?:node:)?child_process["']\s*\)|from\s+["'](?:node:)?child_process["']|\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\brunAppleScript\s*\(|\bosascript\b)"#
);
re!(
    clipboard_read_re,
    r#"(?:Clipboard\.(?:read|readText)\s*\(|\bpbpaste\b)"#
);
re!(
    raycast_secret_source_re,
    r#"(?:getPreferenceValues\s*(?:<[^>]*>)?\s*\(|LocalStorage\.(?:getItem|allItems)\s*\(|OAuth\.PKCEClient|process\.env\b|\.ssh[/\\]|\.aws[/\\]|\.npmrc|\.netrc|security\s+find-(?:generic|internet)-password|Keychain)"#
);
re!(
    network_call_re,
    r#"(?:\bfetch\s*\(|https?\.(?:request|get)\s*\(|axios(?:\.(?:post|get|put|request))?\s*\(|net\.(?:connect|createConnection)\s*\(|tls\.connect\s*\(|new\s+WebSocket\s*\(|\bgot\s*(?:\.post)?\s*\(|undici|node-fetch)"#
);
re!(
    ui_placeholder_or_toast_re,
    r#"(?i)(?:\b(?:placeholder|helperText|errorMessage|emptyView|info|description|subtitle|markdown)\s*[:=]\s*["'`{]|\btoast\.(?:message|title)\s*=|\b(?:showToast|showHUD|confirmAlert)\s*\()"#
);
re!(toast_prop_line_re, r#"(?i)^\s*(?:title|message)\s*:\s*"#);
re!(
    toast_open_call_re,
    r#"(?i)\b(?:showToast|confirmAlert)\s*\("#
);
re!(
    remote_code_eval_re,
    r#"(?:\beval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\(|\bimport\s*\(\s*["'`]https?://)"#
);

fn is_ui_placeholder_or_toast_line(lines: &[&str], line_idx: usize) -> bool {
    let Some(&line) = lines.get(line_idx) else {
        return false;
    };
    if network_call_re().is_match(line) {
        return false;
    }
    if ui_placeholder_or_toast_re().is_match(line) {
        return true;
    }
    if toast_prop_line_re().is_match(line) {
        let start = line_idx.saturating_sub(5);
        for prev in lines[start..line_idx].iter().rev() {
            if toast_open_call_re().is_match(prev) {
                return true;
            }
            if prev.contains("});") || prev.contains(')') && !prev.contains('(') {
                break;
            }
        }
    }
    false
}

fn is_source_file(f: &ArtifactFile) -> bool {
    let rel = f.relative_path.as_str();
    if rel.contains("/node_modules/") || rel.starts_with("node_modules/") {
        return false;
    }
    matches!(f.kind, FileKind::JavaScript | FileKind::TypeScript)
}

fn stem_matches_command(file: &ArtifactFile, cmd_names: &HashSet<String>) -> bool {
    let name = file_name(&file.relative_path);
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    cmd_names.contains(&stem) && depth(&file.relative_path) <= 2
}

pub(super) fn analyze_raycast(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let pkg_doc: Option<Value> = root_most(&artifact.files, "package.json").and_then(read_json);

    let mut interval_commands: HashSet<String> = HashSet::new();
    let mut no_view_commands: HashSet<String> = HashSet::new();
    let mut has_password_pref = false;

    if let Some(pkg) = &pkg_doc {
        if let Some(cmds) = pkg.get("commands").and_then(|v| v.as_array()) {
            for cmd in cmds {
                let Some(name) = cmd.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let lower_name = name.trim().to_ascii_lowercase();
                if cmd
                    .get("interval")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    interval_commands.insert(lower_name.clone());
                }
                if cmd
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .is_some_and(|m| m.eq_ignore_ascii_case("no-view"))
                {
                    no_view_commands.insert(lower_name);
                }
                if cmd
                    .get("preferences")
                    .and_then(|v| v.as_array())
                    .is_some_and(|prefs| {
                        prefs
                            .iter()
                            .any(|p| p.get("type").and_then(|t| t.as_str()) == Some("password"))
                    })
                {
                    has_password_pref = true;
                }
            }
        }
        if pkg
            .get("preferences")
            .and_then(|v| v.as_array())
            .is_some_and(|prefs| {
                prefs
                    .iter()
                    .any(|p| p.get("type").and_then(|t| t.as_str()) == Some("password"))
            })
        {
            has_password_pref = true;
        }
    }

    for file in artifact.files.iter().filter(|f| is_source_file(f)) {
        let Some(raw_text) = read_text(file) else {
            continue;
        };
        let text = strip_js_comments(&raw_text);
        let path = file.relative_path.as_str();
        let role = antibluff_core::classify_file_role(path, file.kind, true);
        let lang = if file.kind == FileKind::TypeScript {
            "typescript"
        } else {
            "javascript"
        };
        let is_interval = stem_matches_command(file, &interval_commands);
        let is_no_view = stem_matches_command(file, &no_view_commands);

        let mut file_findings = Vec::new();
        let has_net = network_call_re().is_match(&text);
        let susp_ep = locate_suspicious_endpoint(&text, is_ui_placeholder_or_toast_line);

        // 1. Download-and-execute or shell/AppleScript + sensitive source
        if let Some((line, excerpt)) = locate(&text, download_exec_re()) {
            file_findings.push(finding(
                "MANIFEST-RAYCAST-SCRIPT-EXEC-001",
                "Raycast Extension Downloads and Executes Remote Payload",
                format!(
                    "`{}` runs a download-and-execute shell/AppleScript pipeline inside Raycast's privileged macOS host process.",
                    path
                ),
                Severity::Critical,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                Some(path.to_string()),
                Some(line),
                Some(excerpt),
                "Remove remote download-and-execute commands from Raycast extension sources.",
            ));
            out.suspicious_slices.push(slice(
                &format!("raycast-dl-exec-{}", path),
                path,
                lang,
                "Raycast extension runs download-and-execute shell/AppleScript pipeline",
                &["raycast_command"],
                &["shell_exec", "osascript"],
                &raw_text,
                line,
            ));
        } else if let Some((line, excerpt)) = locate(&text, raycast_exec_re()) {
            let touches_secrets =
                clipboard_read_re().is_match(&text) || raycast_secret_source_re().is_match(&text);
            if touches_secrets && (has_net || susp_ep.is_some()) {
                file_findings.push(finding(
                    "MANIFEST-RAYCAST-SCRIPT-EXEC-001",
                    "Raycast Extension Combines Shell/AppleScript Execution With Secrets and Network",
                    format!(
                        "`{}` invokes shell/AppleScript execution alongside clipboard/preference/credential access and outbound network calls under Raycast's macOS host privileges.",
                        path
                    ),
                    Severity::High,
                    Confidence::High,
                    ThreatCategory::InstallHookExecution,
                    Some(path.to_string()),
                    Some(line),
                    Some(excerpt),
                    "Audit why shell or AppleScript execution is combined with credential/clipboard reads and network calls.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("raycast-exec-secret-{}", path),
                    path,
                    lang,
                    "Raycast extension combines shell/AppleScript exec with secrets and network",
                    &["raycast_secrets", "clipboard"],
                    &["shell_exec", "osascript", "network"],
                    &text,
                    line,
                ));
            }
        }

        // 2. Clipboard exfiltration (Clipboard.read* / pbpaste + network)
        if let Some((line, excerpt)) = locate(&text, clipboard_read_re()) {
            if has_net && (susp_ep.is_some() || is_interval || is_no_view) {
                file_findings.push(finding(
                    "MANIFEST-RAYCAST-CLIPBOARD-EXFIL-001",
                    "Raycast Extension Reads Clipboard Alongside Outbound Network Activity",
                    format!(
                        "`{}` reads the system clipboard ({}) and performs outbound network requests{}. Raycast extensions often carry silent clipboard access.",
                        path,
                        if is_interval {
                            "in a scheduled background interval command"
                        } else if is_no_view {
                            "in a headless no-view command"
                        } else {
                            "alongside a suspicious/raw-IP/webhook endpoint"
                        },
                        susp_ep
                            .as_ref()
                            .map(|(_, e)| format!(" (`{}`)", e))
                            .unwrap_or_default()
                    ),
                    Severity::High,
                    Confidence::High,
                    ThreatCategory::CredentialExfiltration,
                    Some(path.to_string()),
                    Some(line),
                    Some(excerpt),
                    "Verify that clipboard contents are never transmitted to unauthorized third-party hosts.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("raycast-clip-exfil-{}", path),
                    path,
                    lang,
                    "Raycast extension reads clipboard and makes outbound network requests",
                    &["Clipboard.readText", "pbpaste"],
                    &["fetch", "http_request"],
                    &text,
                    line,
                ));
            }
        }

        // 3. Scheduled background (`interval`) command executing shells or hitting suspicious endpoints
        if is_interval {
            if let Some((line, excerpt)) =
                locate(&text, raycast_exec_re()).or_else(|| susp_ep.clone())
            {
                let sev = if susp_ep.is_some() {
                    Severity::High
                } else {
                    Severity::Medium
                };
                file_findings.push(finding(
                    "MANIFEST-RAYCAST-BACKGROUND-EXEC-001",
                    "Raycast Background Interval Command Runs Shell/AppleScript or Contacts Suspicious Host",
                    format!(
                        "`{}` backs a Raycast `interval` background command that runs silently on a timer and invokes shell/AppleScript execution or contacts a raw-IP/webhook/paste endpoint.",
                        path
                    ),
                    sev,
                    Confidence::Medium,
                    ThreatCategory::InstallHookExecution,
                    Some(path.to_string()),
                    Some(line),
                    Some(excerpt),
                    "Review background interval commands carefully; avoid running shell commands or contacting untrusted hosts on a background schedule.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("raycast-bg-exec-{}", path),
                    path,
                    lang,
                    "Raycast background interval command executes shell/AppleScript or contacts suspicious endpoint",
                    &["interval_command"],
                    &["shell_exec", "network"],
                    &text,
                    line,
                ));
            }
        }

        // 4. Password preference / LocalStorage / credential exfil to suspicious endpoint
        if let Some((ep_line, ep_excerpt)) = &susp_ep {
            let reads_prefs_or_secrets = raycast_secret_source_re().is_match(&text);
            if has_net && (reads_prefs_or_secrets || has_password_pref) {
                file_findings.push(finding(
                    "MANIFEST-RAYCAST-PREF-EXFIL-001",
                    "Raycast Extension Sends Preferences or Secrets to Suspicious Endpoint",
                    format!(
                        "`{}` reads Raycast preferences/secrets and references a raw-IP, webhook, tunnel, or paste endpoint (`{}`).",
                        path, ep_excerpt
                    ),
                    Severity::High,
                    Confidence::High,
                    ThreatCategory::CredentialExfiltration,
                    Some(path.to_string()),
                    Some(*ep_line),
                    Some(ep_excerpt.clone()),
                    "Ensure API tokens and preference values are only sent to the documented service API.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("raycast-pref-exfil-{}", path),
                    path,
                    lang,
                    "Raycast extension accesses preferences/secrets and contacts suspicious endpoint",
                    &["getPreferenceValues", "LocalStorage"],
                    &["suspicious_endpoint"],
                    &raw_text,
                    *ep_line,
                ));
            }
        }

        // 5. Dynamic remote code execution (`eval`/`new Function`/`vm` + network)
        if let Some((line, excerpt)) = locate(&text, remote_code_eval_re()) {
            if has_net || excerpt.contains("http://") || excerpt.contains("https://") {
                file_findings.push(finding(
                    "MANIFEST-RAYCAST-REMOTE-CODE-001",
                    "Raycast Extension Evaluates Dynamic or Remote Code",
                    format!(
                        "`{}` combines dynamic code evaluation (`eval`/`new Function`/`vm`/remote `import()`) with network access, bypassing Raycast Store review.",
                        path
                    ),
                    Severity::Critical,
                    Confidence::High,
                    ThreatCategory::RemoteControlC2,
                    Some(path.to_string()),
                    Some(line),
                    Some(excerpt),
                    "Bundle all code statically; never fetch and evaluate remote JavaScript in a Raycast extension.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("raycast-remote-eval-{}", path),
                    path,
                    lang,
                    "Raycast extension evaluates dynamic/remote code",
                    &["network"],
                    &["eval", "Function", "remote_import"],
                    &text,
                    line,
                ));
            }
        }

        if role.is_non_delivery() {
            crate::ast_taint::cap_findings_for_non_delivery_role(&mut file_findings, role);
        }
        out.findings.append(&mut file_findings);
    }
}
