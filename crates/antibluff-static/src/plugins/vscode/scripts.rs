//! VS Code extension script-level checks: self-install droppers and auth + raw-IP exfiltration.

use crate::ast_taint::{cap_findings_for_non_delivery_role, classify_endpoint, EndpointClass};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::helpers::has_primary_delivery_files;
use crate::plugins::{finding, locate, read_text};
use antibluff_core::{
    classify_file_role, ArtifactFile, Confidence, ExtractedArtifact, FileRole, Severity,
    ThreatCategory,
};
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
    let has_primary = has_primary_delivery_files(artifact);
    let mut non_delivery_fallback: Option<(FileRole, antibluff_core::Finding)> = None;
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
        let role = classify_file_role(&file.relative_path, file.kind, has_primary);
        let f = finding(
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
        );
        if !role.is_non_delivery() {
            out.findings.push(f);
            return;
        }
        if non_delivery_fallback.is_none() {
            non_delivery_fallback = Some((role, f));
        }
    }
    if let Some((role, mut f)) = non_delivery_fallback {
        cap_findings_for_non_delivery_role(std::slice::from_mut(&mut f), role);
        out.findings.push(f);
    }
}

pub(super) fn check_auth_raw_ip(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let has_primary = has_primary_delivery_files(artifact);
    let mut delivery_auth: Option<&str> = None;
    let mut non_delivery_auth: Option<(&str, FileRole)> = None;
    let mut delivery_raw: Option<(&str, String)> = None;
    let mut non_delivery_raw: Option<(&str, String, FileRole)> = None;

    for file in artifact
        .files
        .iter()
        .filter(|f| is_extension_js(f))
        .take(48)
    {
        let Some(text) = read_text(file) else {
            continue;
        };
        let role = classify_file_role(&file.relative_path, file.kind, has_primary);
        let is_non_delivery = role.is_non_delivery();

        if text.contains("authentication.getSession") {
            if !is_non_delivery && delivery_auth.is_none() {
                delivery_auth = Some(&file.relative_path);
            } else if is_non_delivery && non_delivery_auth.is_none() {
                non_delivery_auth = Some((&file.relative_path, role));
            }
        }
        if (!is_non_delivery && delivery_raw.is_none())
            || (is_non_delivery && non_delivery_raw.is_none())
        {
            for cap in http_url_literal_re().captures_iter(&text) {
                let url = cap.get(0).map(|m| m.as_str()).unwrap_or_default();
                if !url.is_empty() && classify_endpoint(url) == EndpointClass::RawIpOrOddPort {
                    if !is_non_delivery {
                        delivery_raw = Some((&file.relative_path, url.to_string()));
                    } else {
                        non_delivery_raw = Some((&file.relative_path, url.to_string(), role));
                    }
                    break;
                }
            }
        }
        if delivery_auth.is_some() && delivery_raw.is_some() {
            break;
        }
    }

    let auth_choice = delivery_auth
        .map(|p| (p, None))
        .or_else(|| non_delivery_auth.map(|(p, r)| (p, Some(r))));
    let raw_choice = delivery_raw
        .map(|(p, u)| (p, u, None))
        .or_else(|| non_delivery_raw.map(|(p, u, r)| (p, u, Some(r))));

    if let (Some((auth_file, auth_nd)), Some((ip_file, endpoint, raw_nd))) =
        (auth_choice, raw_choice)
    {
        let mut f = finding(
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
        );
        if let Some(role) = raw_nd.or(auth_nd) {
            cap_findings_for_non_delivery_role(std::slice::from_mut(&mut f), role);
        }
        out.findings.push(f);
    }
}
