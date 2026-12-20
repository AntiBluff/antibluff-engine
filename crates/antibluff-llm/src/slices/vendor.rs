//! Vendor-domain extraction and endpoint binding checks.

use antibluff_core::{Ecosystem, ExtractedArtifact, SuspiciousSlice};
use serde_json::Value;
use std::fs;
use std::sync::OnceLock;

/// Hosts that are code registries or generic hosting, not vendor domains. Binding against
/// them is meaningless: every package's repository lives on one of them.
const GENERIC_CODE_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
    "npmjs.com",
    "registry.npmjs.org",
    "pypi.org",
    "sourceforge.net",
    "codeberg.org",
];

fn host_regex() -> &'static regex::Regex {
    static HOST_RE: OnceLock<regex::Regex> = OnceLock::new();
    HOST_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)https?://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})"#)
            .expect("valid static host regex")
    })
}

fn collect_hosts<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let re = host_regex();
    let mut observed: Vec<String> = Vec::new();
    for text in texts {
        for cap in re.captures_iter(text) {
            let host = cap[1].to_ascii_lowercase();
            if !observed.contains(&host) {
                observed.push(host);
                if observed.len() >= 16 {
                    return observed;
                }
            }
        }
    }
    observed
}

fn host_matches_vendor(host: &str, declared_host: &str, declared_apex: &str) -> bool {
    let h = host.to_ascii_lowercase();
    registrable_apex(&h) == declared_apex
        || h == declared_host
        || h.ends_with(&format!(".{declared_host}"))
}

/// One factual line binding the network hosts the audited code talks to against the package's
/// own declared domains (repository / homepage).
pub(crate) fn vendor_binding_note(
    declared_url: &str,
    slices: &[SuspiciousSlice],
) -> Option<String> {
    let declared_host = url_host(declared_url)?;
    if declared_host.is_empty() || GENERIC_CODE_HOSTS.contains(&declared_host.as_str()) {
        return None;
    }
    let declared_apex = registrable_apex(&declared_host);
    let observed = collect_hosts(slices.iter().map(|s| s.code.as_str()));
    if observed.is_empty() {
        return None;
    }
    let matched = observed
        .iter()
        .filter(|h| host_matches_vendor(h, &declared_host, &declared_apex))
        .count();
    Some(format!(
        "[vendor endpoints: of the {} distinct network host(s) referenced in the audited code, {} match the package's declared repository/homepage domain ({declared_apex})]",
        observed.len(),
        matched
    ))
}

/// The declared vendor URL of a package (repository / homepage / authorUrl), read from its
/// own manifest. `None` when the package declares no vendor domain.
pub fn declared_vendor_url(ecosystem: Ecosystem, artifact: &ExtractedArtifact) -> Option<String> {
    let mut best: Option<String> = None;
    for f in &artifact.files {
        let rel = f.relative_path.as_str();
        if rel.contains("package_info-") || rel.contains("/node_modules/") {
            continue;
        }
        let read_json = || {
            fs::read_to_string(&f.absolute_path).ok().and_then(|raw| {
                serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')).ok()
            })
        };
        if rel.ends_with("package.json") {
            if let Some(doc) = read_json() {
                if let Some(t) = doc
                    .get("repository")
                    .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(Value::as_str)))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    best = Some(t.to_string());
                }
                if best.is_none() {
                    if let Some(t) = doc
                        .get("homepage")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        best = Some(t.to_string());
                    }
                }
            }
        } else if rel.ends_with("manifest.json")
            && matches!(
                ecosystem,
                Ecosystem::ObsidianPlugin | Ecosystem::FigmaPlugin | Ecosystem::LocalPath
            )
        {
            if let Some(doc) = read_json() {
                if antibluff_core::plugin_ecosystem_from_manifest_json(&doc).is_some() {
                    if let Some(t) = doc
                        .get("authorUrl")
                        .or_else(|| doc.get("fundingUrl"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        best = Some(t.to_string());
                    }
                }
            }
        } else if rel.ends_with("METADATA") || rel.ends_with("PKG-INFO") {
            if let Ok(raw) = fs::read_to_string(&f.absolute_path) {
                for line in raw.lines() {
                    if let Some(h) = line.strip_prefix("Home-page:").map(str::trim) {
                        if !h.is_empty() && h != "UNKNOWN" {
                            best = Some(h.to_string());
                        }
                    }
                }
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

/// Whether every network host referenced in `code` belongs to the vendor that `declared_url`
/// names. `None` when no binding is possible (no declared vendor domain, only a generic
/// code host, or no network host in the code) so callers keep the default grade.
pub fn all_hosts_bind_to_declared(declared_url: &str, code: &str) -> Option<bool> {
    let declared_host = url_host(declared_url)?;
    if declared_host.is_empty() || GENERIC_CODE_HOSTS.contains(&declared_host.as_str()) {
        return None;
    }
    let declared_apex = registrable_apex(&declared_host);
    let observed = collect_hosts([code]);
    if observed.is_empty() {
        return None;
    }
    Some(
        observed
            .iter()
            .all(|h| host_matches_vendor(h, &declared_host, &declared_apex)),
    )
}

/// The registrable domain of a host (`docs.vendor.example` -> `vendor.example`), with the
/// usual second-level-suffix exceptions (`x.co.uk` -> `x.co.uk`).
fn registrable_apex(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() >= 3 {
        let second = labels[labels.len() - 2];
        let last = labels[labels.len() - 1];
        if last.len() == 2 && matches!(second, "co" | "com" | "org" | "net" | "gov" | "ac" | "edu")
        {
            return labels[labels.len() - 3..].join(".");
        }
    }
    if labels.len() >= 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        host.to_string()
    }
}

/// Hostname of a raw URL-ish string, lowercase, without scheme/path/userinfo.
fn url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches("git+").trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or(authority)
        .trim()
        .to_ascii_lowercase();
    (!host.is_empty() && host.contains('.')).then_some(host)
}
