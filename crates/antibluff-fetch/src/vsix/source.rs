use antibluff_core::TargetSpec;
use anyhow::{bail, Context, Result};

#[derive(Debug, Clone)]
pub(super) enum VsixSource {
    Marketplace { publisher: String, name: String },
    OpenVsx { namespace: String, name: String },
    DirectUrl { url: String },
}

/// Where the target points: a Marketplace item id (`publisher.name`), an Open VSX
/// `namespace.name`, or a direct `.vsix` URL.
pub(super) fn resolve_source(target: &TargetSpec) -> Result<VsixSource> {
    let raw = target.source_url.as_deref().unwrap_or(&target.name).trim();
    if raw.contains("://") || raw.starts_with("marketplace.visualstudio.com") {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("marketplace.visualstudio.com") {
            let item = raw
                .split_once("itemName=")
                .map(|(_, rest)| rest.split(['&', '#']).next().unwrap_or(rest).trim())
                .or_else(|| {
                    raw.trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .filter(|s| s.contains('.'))
                });
            let Some(item) = item.filter(|s| s.contains('.') && !s.contains("//")) else {
                bail!(
                    "Marketplace URL is missing an `itemName=<publisher>.<name>` query parameter: {}",
                    raw
                );
            };
            let (publisher, name) = item.split_once('.').context("invalid itemName")?;
            return Ok(VsixSource::Marketplace {
                publisher: publisher.to_string(),
                name: name.to_string(),
            });
        }
        if lower.contains("open-vsx.org") {
            let path = raw.split(['?', '#']).next().unwrap_or(raw);
            let after = path
                .split("/extension/")
                .nth(1)
                .or_else(|| path.split("open-vsx.org/api/").nth(1));
            if let Some(after) = after {
                let mut parts = after.trim_end_matches('/').split('/');
                if let (Some(ns), Some(name)) = (parts.next(), parts.next()) {
                    if !ns.is_empty() && !name.is_empty() {
                        return Ok(VsixSource::OpenVsx {
                            namespace: ns.trim().to_string(),
                            name: name.trim().to_string(),
                        });
                    }
                }
            }
            bail!("Could not parse Open VSX extension URL {}", raw);
        }
        return Ok(VsixSource::DirectUrl {
            url: raw.to_string(),
        });
    }
    if raw.contains('.') && !raw.contains('/') {
        // `publisher.name` (Marketplace first; Open VSX is the fetch-time fallback).
        let (publisher, name) = raw.split_once('.').context("invalid extension id")?;
        return Ok(VsixSource::Marketplace {
            publisher: publisher.trim().to_string(),
            name: name.trim().to_string(),
        });
    }
    if raw.contains('/') && raw.contains('.') {
        return Ok(VsixSource::DirectUrl {
            url: format!("https://{}", raw.trim_start_matches('/')),
        });
    }
    bail!(
        "VS Code / Visual Studio extension target '{}' is not a `publisher.name` id, a Marketplace/Open VSX URL, or a .vsix URL",
        raw
    )
}
