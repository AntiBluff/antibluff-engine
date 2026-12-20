//! VS Code extension script-level checks: self-install droppers and auth + raw-IP exfiltration.

use crate::ast_taint::{classify_endpoint, EndpointClass};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::{finding, locate, read_text};
use antibluff_core::{ArtifactFile, Confidence, ExtractedArtifact, Severity, ThreatCategory};
use regex::Regex;
use std::sync::OnceLock;

fn self_install_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"workbench\.extensions\.installExtension|--install-extension"#)
            .expect("valid regex")
    })
}

fn http_url_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"https?://[A-Za-z0-9._%~-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._%~/-]*)?"#)
            .expect("valid regex")
    })
}

fn is_extension_js(file: &ArtifactFile) -> bool {
    let rel = file.relative_path.as_str();
    (rel.starts_with("extension/") || rel.starts_with("extension\\"))
        && matches!(rel.rsplit('.').next().unwrap_or(""), "js" | "cjs" | "mjs")
        && !rel.contains("node_modules")
        && file.size_bytes <= 4 * 1024 * 1024
}

pub(super) fn check_self_install(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    for file in artifact
        .files
        .iter()
        .filter(|f| is_extension_js(f))
        .take(24)
    {
        let Some(text) = read_text(file) else {
            continue;
        };
        let Some((line, excerpt)) = locate(&text, self_install_re()) else {
            continue;
        };
        let downloads = text.contains("https://")
            && (text.contains("arrayBuffer(") || text.contains("fetch(") || text.contains("axios"));
        let stages = text.contains("writeFile")
            || text.contains("createWriteStream")
            || text.contains("createTmpFile");
        if !downloads || !stages {
            continue;
        }
        out.findings.push(finding(
            "MANIFEST-VSCODE-SELFINSTALL-001",
            "Extension Installs Extensions From Content It Downloads",
            format!(
                "Script '{}' installs extensions from content it downloads at runtime: the script fetches remote data, writes it to disk, and hands the file to the extension host's installer. Whatever the server returns executes on the next activation, with no marketplace review between download and install.",
                file.relative_path
            ),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::DangerousPermission,
            Some(file.relative_path.clone()),
            Some(line),
            Some(excerpt),
            "Check where the installed extension comes from. Extensions should update through the marketplace or a reviewed internal gallery; a self-install channel is a remote code path worth reviewing.",
        ));
        break;
    }
}

pub(super) fn check_auth_raw_ip(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let mut auth_hit: Option<&str> = None;
    let mut raw_endpoint: Option<(&str, String)> = None;
    for file in artifact
        .files
        .iter()
        .filter(|f| is_extension_js(f))
        .take(48)
    {
        let Some(text) = read_text(file) else {
            continue;
        };
        if auth_hit.is_none() && text.contains("authentication.getSession") {
            auth_hit = Some(&file.relative_path);
        }
        if raw_endpoint.is_none() {
            for cap in http_url_literal_re().captures_iter(&text) {
                let url = cap.get(0).map(|m| m.as_str()).unwrap_or_default();
                if !url.is_empty() && classify_endpoint(url) == EndpointClass::RawIpOrOddPort {
                    raw_endpoint = Some((&file.relative_path, url.to_string()));
                    break;
                }
            }
        }
        if auth_hit.is_some() && raw_endpoint.is_some() {
            break;
        }
    }
    if let (Some(auth_file), Some((ip_file, endpoint))) = (auth_hit, raw_endpoint) {
        out.findings.push(finding(
            "MANIFEST-VSCODE-AUTH-RAWIP-001",
            "IDE Authentication Session in a Bundle with Raw-IP Endpoints",
            format!(
                "The extension requests account authentication through `vscode.authentication.getSession` ('{}') while its bundle hardcodes a raw-IP/odd-port endpoint ('{}' in '{}'). An authentication UI that can reach a hardcoded raw address is the shape of a token-exfiltrating \"login\" flow.",
                auth_file, endpoint, ip_file
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
            Some(ip_file.to_string()),
            None,
            Some(format!("auth={} raw_endpoint={}", auth_file, endpoint)),
            "Trace where the authentication session's token is sent. An IDE extension's login should talk to the service it logs into, never to a raw address.",
        ));
    }
}
