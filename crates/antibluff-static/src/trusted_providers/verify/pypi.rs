//! PyPI `METADATA` / `PKG-INFO` verification against trusted catalogs.

use super::urls::{
    extract_repo_slug, extract_url_host, host_matches_trusted_domains, normalize_pypi_name,
};
use crate::trusted_providers::catalogs::{PypiCatalog, VerifiedProviderMatch};

/// For prefix-matched names (`<vendor>-<thing>`), the self-declared repository URL must
/// actually name the package: either the normalized package name or one of its distinctive
/// tokens (the part after the vendor prefix) must appear in the URL.
fn pypi_url_names_package(url: &str, pkg_name: &str, prefixes: &[String]) -> bool {
    let url_norm = normalize_pypi_name(url);
    let norm_name = normalize_pypi_name(pkg_name);
    if !norm_name.is_empty() && url_norm.contains(&norm_name) {
        return true;
    }
    let lower = pkg_name.to_ascii_lowercase();
    let remainder = prefixes
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .filter(|p| lower.starts_with(p.as_str()))
        .max_by_key(|p| p.len())
        .map(|p| lower[p.len()..].to_string())
        .unwrap_or(lower);
    remainder
        .split(['-', '_', '.'])
        .filter(|tok| tok.len() >= 4)
        .any(|tok| url_norm.contains(&normalize_pypi_name(tok)))
}

pub(in crate::trusted_providers) fn verify_pypi_metadata(
    raw: &str,
    catalog: &PypiCatalog,
) -> Option<VerifiedProviderMatch> {
    let mut pkg_name = String::new();
    let mut urls: Vec<&str> = Vec::new();

    for line in raw.lines() {
        if line.trim().is_empty() && !pkg_name.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("Name:") {
            if pkg_name.is_empty() {
                pkg_name = rest.trim().to_string();
            }
        } else if let Some(rest) = line
            .strip_prefix("Home-page:")
            .or_else(|| line.strip_prefix("Download-URL:"))
            .or_else(|| line.strip_prefix("Project-URL:"))
        {
            for token in rest.split(|c: char| c == ',' || c.is_whitespace()) {
                let trimmed = token.trim();
                if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                    urls.push(trimmed);
                }
            }
        }
    }

    if pkg_name.is_empty() {
        return None;
    }
    let norm_name = normalize_pypi_name(&pkg_name);

    for group in &catalog.trusted_groups {
        let exact_name_match = group
            .packages
            .iter()
            .any(|p| normalize_pypi_name(p) == norm_name);
        let prefix_only_match = !exact_name_match
            && group
                .prefixes
                .iter()
                .any(|pref| norm_name.starts_with(&normalize_pypi_name(pref)));
        if !exact_name_match && !prefix_only_match {
            continue;
        }

        for u in &urls {
            if let Some(slug) = extract_repo_slug(u) {
                if let Some(owner) = slug.split('/').next() {
                    let org_verified = group
                        .verified_repo_orgs
                        .iter()
                        .any(|o| o.eq_ignore_ascii_case(owner));
                    let repo_name_corresponds =
                        prefix_only_match && pypi_url_names_package(u, &pkg_name, &group.prefixes);
                    if org_verified && (exact_name_match || repo_name_corresponds) {
                        return Some(VerifiedProviderMatch {
                            ecosystem: "pypi".to_string(),
                            provider_name: group.provider.clone(),
                            matched_identity: pkg_name,
                            verification_proof: format!("repo:{}", slug),
                            verified_repo_orgs: group.verified_repo_orgs.clone(),
                            trusted_domains: group.trusted_domains.clone(),
                        });
                    }
                }
            }
            if let Some(host) = extract_url_host(u) {
                if exact_name_match && host_matches_trusted_domains(&host, &group.trusted_domains) {
                    return Some(VerifiedProviderMatch {
                        ecosystem: "pypi".to_string(),
                        provider_name: group.provider.clone(),
                        matched_identity: pkg_name,
                        verification_proof: format!("domain:{}", host),
                        verified_repo_orgs: group.verified_repo_orgs.clone(),
                        trusted_domains: group.trusted_domains.clone(),
                    });
                }
            }
        }
    }

    None
}
