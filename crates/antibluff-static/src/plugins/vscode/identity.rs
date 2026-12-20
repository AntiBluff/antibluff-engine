//! VS Code extension identity-chain and publisher-squat checks.

use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::{finding, read_text};
use antibluff_core::{ArtifactFile, Confidence, ExtractedArtifact, Severity, ThreatCategory};
use regex::Regex;
use std::sync::OnceLock;

fn vsix_identity_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?s)<Identity\b([^>]*)>"#).expect("valid regex"))
}

fn xml_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?s)\b(Id|Version|Publisher)\s*=\s*"([^"]*)""#).expect("valid regex")
    })
}

/// `(id, version, publisher)` from the VSIX manifest's `<Identity>` element.
pub(super) fn parse_vsix_identity(xml: &str) -> Option<(String, String, String)> {
    let tag = vsix_identity_tag_re().captures(xml)?.get(1)?.as_str();
    let mut id = None;
    let mut version = None;
    let mut publisher = None;
    for cap in xml_attr_re().captures_iter(tag) {
        match &cap[1] {
            "Id" if id.is_none() => id = Some(cap[2].trim().to_string()),
            "Version" if version.is_none() => version = Some(cap[2].trim().to_string()),
            "Publisher" if publisher.is_none() => publisher = Some(cap[2].trim().to_string()),
            _ => {}
        }
    }
    Some((id?, version?, publisher?))
}

pub(super) fn check_identity_mismatches(
    artifact: &ExtractedArtifact,
    pkg_file: Option<&ArtifactFile>,
    pkg_name: &str,
    pkg_publisher: &str,
    pkg_version: &str,
    out: &mut ManifestAnalysisOutput,
) -> Option<(String, String, String)> {
    let mut mismatches: Vec<String> = Vec::new();
    let vsix_file = artifact
        .files
        .iter()
        .find(|f| f.relative_path == "extension.vsixmanifest");
    let vsix_identity = vsix_file
        .and_then(read_text)
        .and_then(|xml| parse_vsix_identity(&xml));
    let identity_path = vsix_file.map(|f| f.relative_path.clone());

    if let Some((id, version, publisher)) = &vsix_identity {
        let id_lower = id.trim().to_ascii_lowercase();
        let publisher_lower = publisher.trim().to_ascii_lowercase();
        if !pkg_name.is_empty() && !id_lower.is_empty() && pkg_name != id_lower {
            mismatches.push(format!(
                "vsixmanifest Id `{}` but package.json name `{}`",
                id, pkg_name
            ));
        }
        if !pkg_version.is_empty() && !version.is_empty() && pkg_version != version {
            mismatches.push(format!(
                "vsixmanifest Version `{}` but package.json version `{}`",
                version, pkg_version
            ));
        }
        let publisher_is_id_like = !publisher_lower.is_empty()
            && !publisher_lower.contains(' ')
            && publisher_lower
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if publisher_is_id_like && !pkg_publisher.is_empty() && publisher_lower != pkg_publisher {
            mismatches.push(format!(
                "vsixmanifest Publisher `{}` but package.json publisher `{}`",
                publisher, pkg_publisher
            ));
        }
    }

    if artifact.metadata.contains_key("marketplace_source") {
        let registry_publisher = artifact
            .metadata
            .get("publisher")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !registry_publisher.is_empty()
            && !pkg_publisher.is_empty()
            && registry_publisher != pkg_publisher
        {
            mismatches.push(format!(
                "registry lists publisher `{}` but the extension declares `{}`",
                registry_publisher, pkg_publisher
            ));
        }
    }

    if !mismatches.is_empty() {
        out.findings.push(finding(
            "MANIFEST-VSCODE-ID-MISMATCH-001",
            "VS Code Extension Identity Mismatch",
            format!(
                "The extension's declared identity does not agree with itself: {}. The marketplace, the extension host, and update checks all key off `publisher.name@version`, so a mismatched identity lets one extension impersonate or shadow another (and receive its updates).",
                mismatches.join("; ")
            ),
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::SupplyChainProvenance,
            identity_path.or_else(|| pkg_file.map(|f| f.relative_path.clone())),
            None,
            Some(mismatches.join(" | ")),
            "Confirm the marketplace listing, the .vsix identity, and the extension manifest agree before installing.",
        ));
    }

    vsix_identity
}

pub(super) fn check_publisher_squat(
    pkg_file: Option<&ArtifactFile>,
    pkg_publisher: &str,
    vsix_identity: Option<&(String, String, String)>,
    out: &mut ManifestAnalysisOutput,
) {
    let mut candidates: Vec<String> = Vec::new();
    if !pkg_publisher.is_empty() {
        candidates.push(pkg_publisher.to_string());
    }
    if let Some((_, _, publisher)) = vsix_identity {
        let publisher_lower = publisher.trim().to_ascii_lowercase();
        if !publisher_lower.is_empty() && !candidates.contains(&publisher_lower) {
            candidates.push(publisher_lower);
        }
    }
    for publisher_for_squat in candidates {
        if publisher_for_squat.is_empty()
            || publisher_for_squat.chars().count() < 4
            || is_trusted_publisher(&publisher_for_squat)
        {
            continue;
        }
        if let Some((near, provider)) = nearest_trusted_publisher(&publisher_for_squat) {
            out.findings.push(finding(
                "MANIFEST-VSCODE-PUBLISHER-SQUAT-001",
                "VS Code Publisher Impersonates a Trusted Marketplace Publisher",
                format!(
                    "The extension is published as `{}`, one edit away from the trusted publisher `{}` ({}). Marketplace extension ids are `publisher.name`, so a near-miss publisher id inherits the real publisher's name recognition while shipping entirely different code.",
                    publisher_for_squat, near, provider
                ),
                Severity::High,
                Confidence::Medium,
                ThreatCategory::SupplyChainProvenance,
                pkg_file.map(|f| f.relative_path.clone()),
                None,
                Some(format!(
                    "publisher={} near-miss={}",
                    publisher_for_squat, near
                )),
                "Compare the publisher id character by character with the official listing; prefer installing from the verified publisher's page.",
            ));
            break;
        }
    }
}

/// Whether `publisher` is an exact (case-insensitive) trusted catalog publisher.
fn is_trusted_publisher(publisher: &str) -> bool {
    let catalogs = crate::trusted_providers::global_catalogs();
    catalogs
        .ide_ext
        .trusted_ide_publishers
        .iter()
        .any(|profile| {
            profile
                .publishers
                .iter()
                .any(|p| p.eq_ignore_ascii_case(publisher))
        })
}

/// The trusted catalog publisher one Damerau-Levenshtein edit away from `publisher`, if any.
fn nearest_trusted_publisher(publisher: &str) -> Option<(String, String)> {
    let catalogs = crate::trusted_providers::global_catalogs();
    for profile in &catalogs.ide_ext.trusted_ide_publishers {
        for trusted in &profile.publishers {
            let trusted = trusted.trim();
            if trusted.chars().count() >= 4
                && !trusted.eq_ignore_ascii_case(publisher)
                && crate::manifests::damerau_levenshtein(publisher, trusted) == 1
            {
                return Some((trusted.to_string(), profile.provider.clone()));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vsix_identity_in_any_attribute_order() {
        let a = r#"<PackageManifest><Metadata><Identity Id="cpptools" Version="1.35.6" Publisher="ms-vscode" Language="en-US"/></Metadata></PackageManifest>"#;
        assert_eq!(
            parse_vsix_identity(a),
            Some(("cpptools".into(), "1.35.6".into(), "ms-vscode".into()))
        );
        let b = r#"<Identity Publisher="redhat" Version="1.0.0" Id="java" />"#;
        assert_eq!(
            parse_vsix_identity(b),
            Some(("java".into(), "1.0.0".into(), "redhat".into()))
        );
        assert!(parse_vsix_identity("<PackageManifest/>").is_none());
    }

    #[test]
    fn trusted_publisher_distance() {
        assert!(is_trusted_publisher("ms-vscode"));
        assert!(!is_trusted_publisher("ms-vscodee"));
        let (near, _) = nearest_trusted_publisher("ms-pyhton").unwrap();
        assert_eq!(near, "ms-python");
        assert!(nearest_trusted_publisher("totally-unrelated-publisher").is_none());
        assert!(nearest_trusted_publisher("vs").is_none());
    }
}
