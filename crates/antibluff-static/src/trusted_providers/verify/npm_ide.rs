//! npm and IDE extension manifest verification against trusted catalogs.

use super::urls::{extract_repo_slug, extract_url_host, host_matches_trusted_domains};
use crate::trusted_providers::catalogs::{IdeExtensionCatalog, NpmCatalog, VerifiedProviderMatch};
use serde_json::Value;

pub(in crate::trusted_providers) fn verify_npm_manifest(
    doc: &Value,
    catalog: &NpmCatalog,
) -> Option<VerifiedProviderMatch> {
    let name = doc.get("name")?.as_str()?.trim();
    let lower_name = name.to_ascii_lowercase();

    let repo_raw = doc
        .get("repository")
        .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(|u| u.as_str())))
        .unwrap_or("");
    let homepage_raw = doc.get("homepage").and_then(|v| v.as_str()).unwrap_or("");
    let bugs_raw = doc
        .get("bugs")
        .and_then(|b| b.as_str().or_else(|| b.get("url").and_then(|u| u.as_str())))
        .unwrap_or("");
    let registry_raw = doc
        .get("publishConfig")
        .and_then(|p| p.get("registry"))
        .and_then(|r| r.as_str())
        .unwrap_or("");
    let bin_url_raw = doc.get("binURL").and_then(|v| v.as_str()).unwrap_or("");

    let repo_slug = extract_repo_slug(repo_raw)
        .or_else(|| extract_repo_slug(bugs_raw))
        .or_else(|| extract_repo_slug(homepage_raw));
    let repo_owner = repo_slug.as_deref().and_then(|s| s.split('/').next());

    // A. Scoped npm package (`@scope/pkg`)
    if let Some((scope, _rest)) = lower_name.split_once('/') {
        for profile in &catalog.trusted_scopes {
            if !profile.scopes.iter().any(|s| s.eq_ignore_ascii_case(scope)) {
                continue;
            }
            let mut proof: Option<String> = None;
            if let Some(owner) = repo_owner {
                if profile
                    .verified_repo_orgs
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(owner))
                {
                    proof = Some(format!("github:{}", repo_slug.as_deref().unwrap_or(owner)));
                }
            }
            if proof.is_none() {
                for candidate_url in [homepage_raw, registry_raw, bugs_raw, bin_url_raw] {
                    if let Some(host) = extract_url_host(candidate_url) {
                        if host_matches_trusted_domains(&host, &profile.trusted_domains) {
                            proof = Some(format!("domain:{}", host));
                            break;
                        }
                    }
                }
            }
            if let Some(verification_proof) = proof {
                return Some(VerifiedProviderMatch {
                    ecosystem: "npm".to_string(),
                    provider_name: profile.provider.clone(),
                    matched_identity: name.to_string(),
                    verification_proof,
                    verified_repo_orgs: profile.verified_repo_orgs.clone(),
                    trusted_domains: profile.trusted_domains.clone(),
                });
            }
        }
    }

    // B. Canonical popular unscoped npm package (`nodemon`, `yarn`, `llnode`, etc.)
    for pkg in &catalog.trusted_packages {
        if !pkg.name.eq_ignore_ascii_case(&lower_name) {
            continue;
        }
        if let Some(ref slug) = repo_slug {
            if pkg
                .verified_repos
                .iter()
                .any(|r| r.eq_ignore_ascii_case(slug))
            {
                let orgs: Vec<String> = pkg
                    .verified_repos
                    .iter()
                    .filter_map(|r| r.split('/').next().map(str::to_string))
                    .collect();
                return Some(VerifiedProviderMatch {
                    ecosystem: "npm".to_string(),
                    provider_name: pkg.provider.clone(),
                    matched_identity: name.to_string(),
                    verification_proof: format!("github:{}", slug),
                    verified_repo_orgs: orgs,
                    trusted_domains: pkg.trusted_domains.clone(),
                });
            }
        }
    }

    None
}

pub(in crate::trusted_providers) fn verify_ide_extension_manifest(
    doc: &Value,
    catalog: &IdeExtensionCatalog,
) -> Option<VerifiedProviderMatch> {
    let publisher = doc.get("publisher")?.as_str()?.trim();
    let name = doc.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let repo_raw = doc
        .get("repository")
        .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(|u| u.as_str())))
        .unwrap_or("");
    let homepage_raw = doc.get("homepage").and_then(|v| v.as_str()).unwrap_or("");

    let repo_slug = extract_repo_slug(repo_raw).or_else(|| extract_repo_slug(homepage_raw));
    let repo_owner = repo_slug.as_deref().and_then(|s| s.split('/').next());

    for profile in &catalog.trusted_ide_publishers {
        if !profile
            .publishers
            .iter()
            .any(|p| p.eq_ignore_ascii_case(publisher))
        {
            continue;
        }
        if let Some(owner) = repo_owner {
            if profile
                .verified_repo_orgs
                .iter()
                .any(|o| o.eq_ignore_ascii_case(owner))
            {
                return Some(VerifiedProviderMatch {
                    ecosystem: "ide_extension".to_string(),
                    provider_name: profile.provider.clone(),
                    matched_identity: format!("{}.{}", publisher, name),
                    verification_proof: format!("github:{}", repo_slug.as_deref().unwrap_or(owner)),
                    verified_repo_orgs: profile.verified_repo_orgs.clone(),
                    trusted_domains: profile.trusted_domains.clone(),
                });
            }
        }
        if let Some(host) = extract_url_host(homepage_raw) {
            if host_matches_trusted_domains(&host, &profile.trusted_domains) {
                return Some(VerifiedProviderMatch {
                    ecosystem: "ide_extension".to_string(),
                    provider_name: profile.provider.clone(),
                    matched_identity: format!("{}.{}", publisher, name),
                    verification_proof: format!("domain:{}", host),
                    verified_repo_orgs: profile.verified_repo_orgs.clone(),
                    trusted_domains: profile.trusted_domains.clone(),
                });
            }
        }
    }

    None
}
