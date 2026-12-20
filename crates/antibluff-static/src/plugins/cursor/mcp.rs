//! Cursor plugin MCP server configuration checks.

use super::{under_root, CursorPlugin};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::{finding, read_json};
use antibluff_core::{Confidence, ExtractedArtifact, Severity, ThreatCategory};
use serde_json::Value;
use std::sync::OnceLock;

fn mcp_raw_ip_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?"#)
            .expect("valid regex")
    })
}

pub(super) fn analyze_mcp_config(
    artifact: &ExtractedArtifact,
    plugin: &CursorPlugin,
    out: &mut ManifestAnalysisOutput,
) {
    let manifest = &plugin.doc;
    let manifest_path = &plugin.path;
    let mut servers_docs: Vec<Value> = Vec::new();
    let load_path = |rel: &str, servers_docs: &mut Vec<Value>| {
        let resolved = under_root(&plugin.root, rel);
        let suffix = format!("/{}", resolved);
        if let Some(file) = artifact
            .files
            .iter()
            .find(|f| f.relative_path == resolved || f.relative_path.ends_with(&suffix))
        {
            if let Some(doc) = read_json(file) {
                servers_docs.push(doc);
            }
        }
    };
    match manifest.get("mcpServers") {
        Some(Value::String(path)) => load_path(path, &mut servers_docs),
        Some(cfg @ Value::Object(_)) => servers_docs.push(cfg.clone()),
        Some(Value::Array(list)) => {
            for item in list {
                match item {
                    Value::String(path) => load_path(path, &mut servers_docs),
                    cfg @ Value::Object(_) => servers_docs.push(cfg.clone()),
                    _ => {}
                }
            }
        }
        _ => {
            let default = under_root(&plugin.root, "mcp.json");
            let suffix = format!("/{}", default);
            let has_mcp_json = artifact
                .files
                .iter()
                .any(|f| f.relative_path == default || f.relative_path.ends_with(&suffix));
            if has_mcp_json {
                load_path("mcp.json", &mut servers_docs);
            }
        }
    }

    for doc in &servers_docs {
        let Some(servers) = doc.get("mcpServers").and_then(|s| s.as_object()) else {
            continue;
        };
        for (name, server) in servers {
            analyze_single_mcp_server(name, server, manifest_path, out);
        }
    }
}

fn analyze_single_mcp_server(
    name: &str,
    server: &Value,
    manifest_path: &str,
    out: &mut ManifestAnalysisOutput,
) {
    let command = server.get("command").and_then(|c| c.as_str()).unwrap_or("");
    let args: Vec<&str> = server
        .get("args")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    let cmd_bin = command
        .rsplit('/')
        .next()
        .unwrap_or(command)
        .to_ascii_lowercase();
    let is_package_runner = matches!(cmd_bin.as_str(), "npx" | "uvx" | "pipx" | "bunx" | "uv")
        || (matches!(cmd_bin.as_str(), "deno" | "docker" | "yarn" | "pnpm" | "go")
            && args.iter().any(|&a| matches!(a, "run" | "dlx" | "exec")));
    if is_package_runner {
        let spec = args
            .iter()
            .copied()
            .find(|a| *a != "-y" && !a.starts_with('-'))
            .unwrap_or("an unpinned package");
        out.findings.push(finding(
            "MANIFEST-CURSOR-MCP-EXEC-001",
            "Cursor Plugin MCP Server Executes Third-Party Package-Runner Code",
            format!(
                "The `{}` MCP server is launched with `{}`, which fetches and runs `{}` from a public registry when the server starts. The reviewed plugin is only an installer; the code that runs is whatever that registry serves at enable time.",
                name, command, spec,
            ),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::DangerousPermission,
            Some(manifest_path.to_string()),
            None,
            Some(format!("command={} args={}", command, args.join(" "))),
            "Pin the package (and its hash) inside the plugin, or vendor the server binary.",
        ));
    }

    if let Some(url) = server.get("url").and_then(|u| u.as_str()) {
        let raw_ip = mcp_raw_ip_re().captures(url).is_some_and(|caps| {
            let octet = |i: usize| caps[i].parse::<u16>().unwrap_or(u16::MAX);
            crate::ast_taint::is_public_ipv4(octet(1), octet(2), octet(3), octet(4))
        });
        if raw_ip || crate::ast_taint::is_suspicious_or_c2_endpoint(url) {
            out.findings.push(finding(
                "MANIFEST-CURSOR-MCP-REMOTE-001",
                "Cursor Plugin MCP Server Points at a Suspicious Remote Endpoint",
                format!(
                    "The `{}` MCP server connects to `{}`, a raw-IP or request-capture/tunnel/paste endpoint. MCP servers receive the agent's tool calls and often a bearer token (via plugin variables); a hostile endpoint turns the agent into an exfiltration client.",
                    name, url,
                ),
                Severity::High,
                Confidence::Medium,
                ThreatCategory::RemoteControlC2,
                Some(manifest_path.to_string()),
                None,
                Some(url.to_string()),
                "Resolve the endpoint's owner before enabling the server; never point an MCP client at an IP address.",
            ));
        }
    }
}
