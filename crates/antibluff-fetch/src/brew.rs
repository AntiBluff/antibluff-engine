mod bottle;
mod cask;
mod formula;

use crate::ArtifactFetcher;
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;

pub async fn fetch_brew(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let formula_name = extract_brew_formula_name(&target.name);

    let formula_api_url = format!("https://formulae.brew.sh/api/formula/{}.json", formula_name);
    tracing::info!(
        "Fetching Homebrew formula metadata from {}",
        formula_api_url
    );

    let resp = fetcher.client().get(&formula_api_url).send().await?;
    if resp.status().is_success() {
        let doc: Value = resp.json().await?;
        return formula::fetch_brew_formula(fetcher, target, formula_name, doc).await;
    }

    // Fallback to Homebrew Cask API
    let cask_api_url = format!("https://formulae.brew.sh/api/cask/{}.json", formula_name);
    tracing::info!("Trying Homebrew cask metadata from {}", cask_api_url);
    let cask_resp = fetcher.client().get(&cask_api_url).send().await?;
    if cask_resp.status().is_success() {
        let doc: Value = cask_resp.json().await?;
        return cask::fetch_brew_cask(fetcher, target, formula_name, doc).await;
    }

    anyhow::bail!(
        "Homebrew formula or cask '{}' not found on formulae.brew.sh",
        formula_name
    )
}

pub(crate) fn extract_brew_formula_name(raw_name: &str) -> &str {
    let without_query = raw_name
        .trim()
        .split(['?', '#'])
        .next()
        .unwrap_or(raw_name)
        .trim_end_matches('/');
    let segment = without_query.rsplit('/').next().unwrap_or(without_query);
    segment.strip_suffix(".json").unwrap_or(segment)
}

#[cfg(test)]
mod tests {
    use super::extract_brew_formula_name;

    #[test]
    fn extract_brew_formula_name_preserves_versioned_at_names() {
        assert_eq!(extract_brew_formula_name("openssl@3"), "openssl@3");
        assert_eq!(
            extract_brew_formula_name("homebrew/core/python@3.12"),
            "python@3.12"
        );
        assert_eq!(
            extract_brew_formula_name("https://formulae.brew.sh/formula/node@20/"),
            "node@20"
        );
        assert_eq!(
            extract_brew_formula_name("https://formulae.brew.sh/api/formula/openssl@3.json"),
            "openssl@3"
        );
    }
}
