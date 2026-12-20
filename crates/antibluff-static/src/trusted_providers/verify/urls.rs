//! URL, domain, repository slug, and package-name normalization helpers.

use crate::trusted_providers::catalogs::VerifiedProviderMatch;
use regex::Regex;
use std::sync::OnceLock;
use url::Url;

pub(in crate::trusted_providers) fn url_belongs_to_provider(
    raw_url: &str,
    verified: &VerifiedProviderMatch,
) -> bool {
    let Some(host) = extract_url_host(raw_url) else {
        return false;
    };
    if matches!(host.as_str(), "localhost" | "127.0.0.1") {
        return true;
    }
    if matches!(
        host.as_str(),
        "github.com" | "raw.githubusercontent.com" | "objects.githubusercontent.com"
    ) {
        if let Some(slug) = extract_repo_slug(raw_url) {
            if let Some(owner) = slug.split('/').next() {
                if verified
                    .verified_repo_orgs
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(owner))
                {
                    return true;
                }
            }
        }
    }
    host_matches_trusted_domains(&host, &verified.trusted_domains)
}

pub(super) fn host_matches_trusted_domains(host: &str, trusted_domains: &[String]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    trusted_domains.iter().any(|dom| {
        let d = dom
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        h == d || h.ends_with(&format!(".{}", d))
    })
}

pub(super) fn extract_url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let candidate = trimmed.strip_prefix("git+").unwrap_or(trimmed);
    let parsed = Url::parse(candidate).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}

pub(super) fn extract_repo_slug(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let stripped = lower.strip_prefix("github:").unwrap_or(&lower);
    if !stripped.contains("://")
        && !stripped.contains('@')
        && stripped.matches('/').count() == 1
        && !stripped.starts_with('.')
        && !stripped.starts_with('/')
    {
        let (owner, repo) = stripped.split_once('/')?;
        let clean_repo = repo.trim_end_matches(".git");
        if !owner.is_empty() && !clean_repo.is_empty() {
            return Some(format!("{}/{}", owner, clean_repo));
        }
    }

    for marker in [
        "github.com/",
        "github.com:",
        "bitbucket.org/",
        "gitlab.com/",
    ] {
        if let Some(after) = lower.split(marker).nth(1) {
            let mut parts = after.split('/');
            let owner = parts.next()?.trim_matches(|c: char| {
                !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.')
            });
            let repo = parts
                .next()?
                .split(['#', '?', '"', '\'', ' ', ')'])
                .next()?
                .trim_end_matches(".git")
                .trim_matches(|c: char| {
                    !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.')
                });
            if !owner.is_empty() && !repo.is_empty() {
                return Some(format!("{}/{}", owner, repo));
            }
        }
    }

    None
}

pub(super) fn normalize_pypi_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !last_dash {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out
}

pub(crate) fn extract_http_urls(text: &str) -> Vec<String> {
    static HTTP_URL_RE: OnceLock<Regex> = OnceLock::new();
    let re = HTTP_URL_RE.get_or_init(|| {
        Regex::new(r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+"#).expect("valid regex")
    });
    re.find_iter(text)
        .map(|m| {
            m.as_str()
                .trim_end_matches(['"', '\'', ')', ']', '}', ',', ';', '.'])
                .to_string()
        })
        .collect()
}
