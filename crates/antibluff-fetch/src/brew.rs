mod bottle;
mod cask;
mod formula;
mod tap;

use crate::ArtifactFetcher;
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;

pub async fn fetch_brew(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    match tap::parse_brew_target(&target.name)? {
        tap::BrewTargetKind::ThirdPartyTap(tap_spec) => {
            tap::fetch_brew_tap(fetcher, target, &tap_spec).await
        }
        tap::BrewTargetKind::CoreFormula(formula_name) => {
            fetch_core_formula(fetcher, target, &formula_name).await
        }
        tap::BrewTargetKind::CoreCask(cask_name) => {
            fetch_core_cask(fetcher, target, &cask_name).await
        }
        tap::BrewTargetKind::CoreAuto(formula_name) => {
            let formula_api_url =
                format!("https://formulae.brew.sh/api/formula/{}.json", formula_name);
            tracing::info!(
                "Fetching Homebrew formula metadata from {}",
                formula_api_url
            );

            let resp = fetcher.client().get(&formula_api_url).send().await?;
            if resp.status().is_success() {
                let doc: Value = resp.json().await?;
                return formula::fetch_brew_formula(fetcher, target, &formula_name, doc).await;
            }

            // Fallback to Homebrew Cask API
            let cask_api_url = format!("https://formulae.brew.sh/api/cask/{}.json", formula_name);
            tracing::info!("Trying Homebrew cask metadata from {}", cask_api_url);
            let cask_resp = fetcher.client().get(&cask_api_url).send().await?;
            if cask_resp.status().is_success() {
                let doc: Value = cask_resp.json().await?;
                return cask::fetch_brew_cask(fetcher, target, &formula_name, doc).await;
            }

            anyhow::bail!(
                "Homebrew formula or cask '{}' not found on formulae.brew.sh",
                formula_name
            )
        }
    }
}

async fn fetch_core_formula(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    formula_name: &str,
) -> Result<ExtractedArtifact> {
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
    anyhow::bail!(
        "Homebrew core formula '{}' not found on formulae.brew.sh",
        formula_name
    )
}

async fn fetch_core_cask(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    cask_name: &str,
) -> Result<ExtractedArtifact> {
    let cask_api_url = format!("https://formulae.brew.sh/api/cask/{}.json", cask_name);
    tracing::info!("Fetching Homebrew cask metadata from {}", cask_api_url);
    let cask_resp = fetcher.client().get(&cask_api_url).send().await?;
    if cask_resp.status().is_success() {
        let doc: Value = cask_resp.json().await?;
        return cask::fetch_brew_cask(fetcher, target, cask_name, doc).await;
    }
    anyhow::bail!(
        "Homebrew cask '{}' not found on formulae.brew.sh",
        cask_name
    )
}
