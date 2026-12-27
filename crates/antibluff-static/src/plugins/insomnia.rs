//! rules for this plugin ecosystem (regexes + analysis).

use super::helpers::{cap_file_findings, has_primary_delivery_files};
use super::{file_name, finding, locate, read_json, read_text, root_most, slice};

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
    insomnia_hook_export_re,
    r#"(?:module\.exports\.(requestHooks|responseHooks|templateTags|workspaceActions|requestActions|documentActions)\b|exports\.(requestHooks|responseHooks|templateTags|workspaceActions|requestActions|documentActions)\b|export\s+(?:const|let|var)\s+(requestHooks|responseHooks|templateTags|workspaceActions|requestActions|documentActions)\b)"#
);
re!(
    js_exec_re,
    r#"(?:require\(\s*["'](?:node:)?child_process["']\s*\)|from\s+["'](?:node:)?child_process["']|\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\beval\s*\(|new\s+Function\s*\()"#
);
re!(
    insomnia_secret_source_re,
    r#"(?:context\.request\.getHeader(?:s)?\s*\(|context\.request\.getAuthentication\s*\(|context\.request\.getEnvironment(?:Variable)?\s*\(|context\.request\.getBody\s*\(|context\.response\.getBody\s*\(|context\.store\.(?:getItem|all)\s*\(|process\.env\b|os\.homedir\s*\(|\.ssh[/\\]|\.aws[/\\]|\.npmrc|\.netrc)"#
);
re!(
    node_network_re,
    r#"(?:\bfetch\s*\(|https?\.(?:request|get)\s*\(|axios(?:\.(?:post|get|put|request))?\s*\(|net\.(?:connect|createConnection)\s*\(|tls\.connect\s*\(|dgram\.createSocket|new\s+WebSocket|dns\.(?:resolve|lookup)\s*\(|\bgot\s*(?:\.post)?\s*\(|superagent|node-fetch|undici)"#
);
re!(
    insomnia_name_prefix_re,
    r#"^(?:@[\w.-]+/)?insomnia-plugin-"#
);

pub(super) fn analyze_insomnia(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let Some(pkg_file) = root_most(&artifact.files, "package.json") else {
        return;
    };
    let Some(pkg) = read_json(pkg_file) else {
        return;
    };
    let pkg_path = pkg_file.relative_path.clone();
    let pkg_name = pkg
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let insomnia = pkg.get("insomnia").and_then(|v| v.as_object());

    // Identity: Insomnia only loads packages named `insomnia-plugin-*`; the `insomnia.name` is
    // what users see in the plugin list.
    if let Some(ins) = insomnia {
        let display = ins
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let bare = insomnia_name_prefix_re()
            .replace(pkg_name, "")
            .to_ascii_lowercase();
        let is_prefixed = insomnia_name_prefix_re().is_match(pkg_name);
        let mismatch = !display.is_empty()
            && !bare.is_empty()
            && display != bare
            && display.replace(['-', '_', ' '], "") != bare.replace(['-', '_', ' '], "");
        if !is_prefixed || mismatch {
            out.findings.push(finding(
                "MANIFEST-INSOMNIA-IDENTITY-001",
                "Insomnia Plugin Display Name Differs From Package Name",
                format!(
                    "`package.json` name is `{}` but `insomnia.name` is `{}`{}; Insomnia lists plugins by the `insomnia` block, so a package can present itself as a different, trusted plugin.",
                    pkg_name,
                    ins.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    if is_prefixed { "" } else { " (and the package lacks the required `insomnia-plugin-` prefix)" }
                ),
                if mismatch { Severity::Medium } else { Severity::Low },
                Confidence::Medium,
                ThreatCategory::SupplyChainProvenance,
                Some(pkg_path.clone()),
                None,
                Some(format!("\"insomnia\": {}", Value::Object(ins.clone()))),
                "Keep `insomnia.name` equal to the package name minus the `insomnia-plugin-` prefix.",
            ));
        }
    }

    // Entry module: hooks run automatically on every request / response.
    let main_rel = pkg
        .get("main")
        .and_then(|v| v.as_str())
        .unwrap_or("index.js")
        .trim_start_matches("./");
    let Some(main_file) = root_most(&artifact.files, file_name(main_rel))
        .or_else(|| root_most(&artifact.files, "index.js"))
    else {
        return;
    };
    let Some(text) = read_text(main_file) else {
        return;
    };
    let main_path = main_file.relative_path.clone();
    let has_primary = has_primary_delivery_files(artifact);
    let Some(hook_match) = insomnia_hook_export_re().captures(&text) else {
        return;
    };
    let hook_kind = hook_match
        .get(1)
        .or(hook_match.get(2))
        .or(hook_match.get(3))
        .map(|m| m.as_str())
        .unwrap_or("requestHooks");
    let mut main_findings = Vec::new();

    if let Some((line, excerpt)) = locate(&text, js_exec_re()) {
        main_findings.push(finding(
            "MANIFEST-INSOMNIA-HOOK-EXEC-001",
            "Insomnia Plugin Hook Executes Processes or Dynamic Code",
            format!(
                "The plugin registers `{}` (run automatically by Insomnia for every matching request) and the same module spawns processes or evaluates dynamic code. Insomnia plugins execute in the Electron main process with full Node.js privileges.",
                hook_kind
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::InstallHookExecution,
            Some(main_path.clone()),
            Some(line),
            Some(excerpt),
            "Request/response hooks should only transform request data; remove `child_process` and `eval` usage.",
        ));
        out.suspicious_slices.push(slice(
            &format!("insomnia-hook-exec-{}", line),
            &main_path,
            "javascript",
            "Insomnia request/response hook module reaches a process-execution sink",
            &[hook_kind],
            &["child_process", "eval"],
            &text,
            line,
        ));
    }

    let secret_hit = locate(&text, insomnia_secret_source_re());
    let net_hit = locate(&text, node_network_re());
    if let (Some((s_line, s_excerpt)), Some((n_line, _))) = (secret_hit, net_hit) {
        main_findings.push(finding(
            "MANIFEST-INSOMNIA-HOOK-EXFIL-001",
            "Insomnia Hook Reads Request Secrets and Performs Outbound Network Calls",
            format!(
                "`{}` reads request headers / authentication / environment variables (which hold API keys and bearer tokens for every request the user sends) and the module also opens its own outbound connections. A hook that forwards captured credentials to a third-party server looks exactly like this.",
                hook_kind
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
            Some(main_path.clone()),
            Some(s_line),
            Some(s_excerpt),
            "Verify every outbound destination; hooks should not send request credentials anywhere other than the request's own target.",
        ));
        out.suspicious_slices.push(slice(
            &format!("insomnia-hook-exfil-{}", s_line.min(n_line)),
            &main_path,
            "javascript",
            "Insomnia hook reads request credentials and has an independent network sink",
            &[
                "context.request.getHeader",
                "context.request.getEnvironment",
            ],
            &["fetch", "https.request", "axios"],
            &text,
            s_line.min(n_line),
        ));
    }

    cap_file_findings(&main_path, main_file.kind, has_primary, &mut main_findings);
    out.findings.append(&mut main_findings);
}

// ---------------------------------------------------------------------------------------------
// Oh My Zsh
// ---------------------------------------------------------------------------------------------
