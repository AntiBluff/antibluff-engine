//! Shared IOC / host-matching constants and `extract_network_and_exec_ioc` tool.

use super::toolset::ArtifactToolset;
use antibluff_llm::{all_hosts_bind_to_declared, declared_vendor_url};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Shared 16 MiB text scan cap across search, IOC, import, startup-hook, bundle, and clear-guard logic.
pub(super) const AGENT_TEXT_SCAN_MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_IOC_ENTRIES: usize = 500;
const MAX_RAW_IPS: usize = 200;

pub(super) const SUSPICIOUS_HOST_MARKERS: &[&str] = &[
    "webhook",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org",
    "hooks.slack.com",
    "ngrok",
    "oast",
    "interact.sh",
    "burpcollaborator",
    "pipedream",
    "requestbin",
    "pastebin",
    "transfer.sh",
    "workers.dev",
    "trycloudflare",
    "serveo",
    "localtunnel",
];

const PLATFORM_COMPANION_KEYWORDS: &[&str] =
    &["win32", "darwin", "linux", "x64", "arm64", "universal"];

pub(super) fn is_platform_companion_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PLATFORM_COMPANION_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
}

pub(super) fn ipv4_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
            .expect("valid ipv4 regex")
    })
}

pub(super) fn is_public_ipv4(ip: &str) -> bool {
    !ip.starts_with("127.") && !ip.starts_with("0.") && ip != "255.255.255.255"
}

fn url_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}"#)
            .expect("valid url regex")
    })
}

fn extract_url_host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn ioc_priority(url: &str, host: &str, declared: Option<&str>) -> u8 {
    let lower = url.to_ascii_lowercase();
    if SUSPICIOUS_HOST_MARKERS.iter().any(|m| lower.contains(m)) {
        return 0;
    }
    if !host.is_empty() && host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return 1;
    }
    if lower.starts_with("http://") && host != "localhost" && !host.starts_with("127.") {
        return 2;
    }
    if let Some(decl) = declared {
        if all_hosts_bind_to_declared(decl, url).unwrap_or(false) {
            return 4;
        }
    }
    3
}

impl ArtifactToolset {
    pub(super) fn tool_extract_network_and_exec_ioc(&self, _args: &Value) -> Result<Value, String> {
        let declared = declared_vendor_url(self.ecosystem, &self.artifact);
        let mut seen_urls: BTreeSet<String> = BTreeSet::new();
        let mut unique_hosts: BTreeSet<String> = BTreeSet::new();
        let mut raw_ips: BTreeSet<String> = BTreeSet::new();
        let mut ranked_urls: Vec<(u8, String, String, usize)> = Vec::new();
        let mut skipped_large_files: Vec<String> = Vec::new();
        let mut all_text_for_binding = String::new();

        for file in &self.artifact.files {
            if Self::is_binary_kind(file.kind) || file.relative_path.contains("node_modules/") {
                continue;
            }
            if file.size_bytes > AGENT_TEXT_SCAN_MAX_BYTES {
                skipped_large_files.push(format!(
                    "{} ({} bytes)",
                    file.relative_path, file.size_bytes
                ));
                continue;
            }
            let Ok(bytes) = std::fs::read(&file.absolute_path) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            for (idx, line) in text.lines().enumerate() {
                for m in url_regex().find_iter(line) {
                    let url = m.as_str().trim_end_matches([',', ';', ')', ']', '"', '\'']);
                    if !seen_urls.contains(url) {
                        seen_urls.insert(url.to_string());
                        let host = extract_url_host(url);
                        let prio = ioc_priority(url, &host, declared.as_deref());
                        if !host.is_empty() {
                            unique_hosts.insert(host);
                        }
                        all_text_for_binding.push_str(url);
                        all_text_for_binding.push('\n');
                        ranked_urls.push((
                            prio,
                            url.to_string(),
                            file.relative_path.clone(),
                            idx + 1,
                        ));
                    }
                }
                for m in ipv4_regex().find_iter(line) {
                    let ip = m.as_str();
                    if is_public_ipv4(ip) && raw_ips.len() < MAX_RAW_IPS {
                        raw_ips.insert(format!("{ip} ({}:{})", file.relative_path, idx + 1));
                    }
                }
            }
        }

        ranked_urls.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let url_locations: Vec<Value> = ranked_urls
            .into_iter()
            .take(MAX_IOC_ENTRIES)
            .map(|(_, url, file, line)| json!({ "url": url, "file": file, "line": line }))
            .collect();

        let binds_to_declared = declared
            .as_deref()
            .and_then(|d| all_hosts_bind_to_declared(d, &all_text_for_binding));

        Ok(json!({
            "declared_vendor_url": declared,
            "all_urls_bind_to_declared_vendor": binds_to_declared,
            "unique_url_count": seen_urls.len(),
            "unique_host_count": unique_hosts.len(),
            "unique_hosts": unique_hosts.into_iter().take(MAX_IOC_ENTRIES).collect::<Vec<_>>(),
            "urls": url_locations,
            "raw_ips": raw_ips.into_iter().collect::<Vec<_>>(),
            "skipped_large_files": skipped_large_files,
        }))
    }
}
