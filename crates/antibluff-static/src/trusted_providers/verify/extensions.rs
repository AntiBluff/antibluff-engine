//! Browser extension, Homebrew formula, and AI skill / Cursor plugin verification.

use super::urls::extract_repo_slug;
use crate::trusted_providers::catalogs::{
    BrewAndSkillsCatalog, BrowserExtensionCatalog, VerifiedProviderMatch,
};
use antibluff_core::{ExtractedArtifact, FileKind};
use serde_json::Value;
use std::fs;

pub(in crate::trusted_providers) fn verify_browser_extension_manifest(
    resolved_name: &str,
    doc: &Value,
    catalog: &BrowserExtensionCatalog,
) -> Option<VerifiedProviderMatch> {
    let ext_name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(resolved_name);
    let homepage_url = doc
        .get("homepage_url")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let gecko_id = doc
        .get("browser_specific_settings")
        .or_else(|| doc.get("applications"))
        .and_then(|b| b.get("gecko"))
        .and_then(|g| g.get("id"))
        .and_then(|id| id.as_str())
        .unwrap_or("");

    let resolved_lower = resolved_name.to_ascii_lowercase();

    for profile in &catalog.trusted_browser_extensions {
        for cid in &profile.chrome_extension_ids {
            if !cid.is_empty() && resolved_lower.contains(&cid.to_ascii_lowercase()) {
                return Some(VerifiedProviderMatch {
                    ecosystem: "browser_extension".to_string(),
                    provider_name: profile.provider.clone(),
                    matched_identity: ext_name.to_string(),
                    verification_proof: format!("chrome_id:{}", cid),
                    verified_repo_orgs: profile.verified_repo_orgs.clone(),
                    trusted_domains: profile.trusted_domains.clone(),
                });
            }
        }

        if !gecko_id.is_empty() {
            for gid in &profile.firefox_gecko_ids {
                let matched = if gid.starts_with('@') {
                    gecko_id
                        .to_ascii_lowercase()
                        .ends_with(&gid.to_ascii_lowercase())
                } else {
                    gecko_id.eq_ignore_ascii_case(gid)
                };
                if matched {
                    return Some(VerifiedProviderMatch {
                        ecosystem: "browser_extension".to_string(),
                        provider_name: profile.provider.clone(),
                        matched_identity: ext_name.to_string(),
                        verification_proof: format!("gecko_id:{}", gecko_id),
                        verified_repo_orgs: profile.verified_repo_orgs.clone(),
                        trusted_domains: profile.trusted_domains.clone(),
                    });
                }
            }
        }

        if let Some(slug) = extract_repo_slug(homepage_url) {
            if let Some(owner) = slug.split('/').next() {
                if profile
                    .verified_repo_orgs
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(owner))
                {
                    return Some(VerifiedProviderMatch {
                        ecosystem: "browser_extension".to_string(),
                        provider_name: profile.provider.clone(),
                        matched_identity: ext_name.to_string(),
                        verification_proof: format!("github:{}", slug),
                        verified_repo_orgs: profile.verified_repo_orgs.clone(),
                        trusted_domains: profile.trusted_domains.clone(),
                    });
                }
            }
        }
    }

    None
}

pub(super) fn verify_homebrew_or_skill(
    artifact: &ExtractedArtifact,
    catalog: &BrewAndSkillsCatalog,
) -> Option<VerifiedProviderMatch> {
    for f in &artifact.files {
        if f.kind == FileKind::Ruby && f.relative_path.ends_with(".rb") {
            if let Ok(raw) = fs::read_to_string(&f.absolute_path) {
                if raw.contains("ghcr.io/v2/homebrew/core")
                    || raw.contains("Homebrew/homebrew-core")
                {
                    return Some(VerifiedProviderMatch {
                        ecosystem: "homebrew".to_string(),
                        provider_name: catalog.homebrew.provider.clone(),
                        matched_identity: artifact.resolved_name.clone(),
                        verification_proof: "bottle:ghcr.io/v2/homebrew/core".to_string(),
                        verified_repo_orgs: catalog.homebrew.verified_repo_orgs.clone(),
                        trusted_domains: catalog.homebrew.trusted_bottle_domains.clone(),
                    });
                }
            }
        }
    }

    let has_skill_md = artifact
        .files
        .iter()
        .any(|f| f.relative_path.to_ascii_lowercase().ends_with("skill.md"));
    let has_cursor_plugin = artifact
        .files
        .iter()
        .any(|f| f.relative_path == ".cursor-plugin/plugin.json");
    if has_skill_md || has_cursor_plugin {
        for f in &artifact.files {
            if f.relative_path.ends_with("origin.json")
                || f.relative_path.ends_with("package.json")
                || f.relative_path.ends_with(".cursor-plugin/plugin.json")
                || f.relative_path.ends_with(".cursor-plugin/marketplace.json")
                || f.relative_path == "plugin.json"
            {
                if let Ok(raw) = fs::read_to_string(&f.absolute_path) {
                    if let Some(slug) = extract_repo_slug(&raw) {
                        if let Some(owner) = slug.split('/').next() {
                            if catalog
                                .ai_skills
                                .verified_repo_orgs
                                .iter()
                                .any(|o| o.eq_ignore_ascii_case(owner))
                            {
                                return Some(VerifiedProviderMatch {
                                    ecosystem: "ai_skill".to_string(),
                                    provider_name: catalog.ai_skills.provider.clone(),
                                    matched_identity: artifact.resolved_name.clone(),
                                    verification_proof: format!("github:{}", slug),
                                    verified_repo_orgs: catalog
                                        .ai_skills
                                        .verified_repo_orgs
                                        .clone(),
                                    trusted_domains: catalog.ai_skills.trusted_domains.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    None
}
