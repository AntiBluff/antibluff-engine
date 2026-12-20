//! Trusted-provider catalog types and the embedded JSON catalog loader
//! (npm scopes/packages, PyPI groups, browser/IDE extensions, Homebrew, AI skills).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use super::*;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NpmCatalog {
    #[serde(default)]
    pub trusted_scopes: Vec<NpmScopeProfile>,
    #[serde(default)]
    pub trusted_packages: Vec<NpmPackageProfile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NpmScopeProfile {
    pub provider: String,
    pub scopes: Vec<String>,
    pub verified_repo_orgs: Vec<String>,
    pub trusted_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NpmPackageProfile {
    pub provider: String,
    pub name: String,
    pub verified_repos: Vec<String>,
    pub trusted_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PypiCatalog {
    #[serde(default)]
    pub trusted_groups: Vec<PypiGroupProfile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PypiGroupProfile {
    pub provider: String,
    pub packages: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    pub verified_repo_orgs: Vec<String>,
    pub trusted_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BrowserExtensionCatalog {
    #[serde(default)]
    pub trusted_browser_extensions: Vec<BrowserExtensionProfile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrowserExtensionProfile {
    pub provider: String,
    #[serde(default)]
    pub chrome_extension_ids: Vec<String>,
    #[serde(default)]
    pub firefox_gecko_ids: Vec<String>,
    pub verified_repo_orgs: Vec<String>,
    pub trusted_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct IdeExtensionCatalog {
    #[serde(default)]
    pub trusted_ide_publishers: Vec<IdePublisherProfile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IdePublisherProfile {
    pub provider: String,
    pub publishers: Vec<String>,
    pub verified_repo_orgs: Vec<String>,
    pub trusted_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BrewAndSkillsCatalog {
    pub homebrew: HomebrewProfile,
    pub ai_skills: AiSkillsProfile,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HomebrewProfile {
    pub provider: String,
    #[serde(default)]
    pub verified_taps: Vec<String>,
    #[serde(default)]
    pub verified_repo_orgs: Vec<String>,
    #[serde(default)]
    pub trusted_bottle_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AiSkillsProfile {
    pub provider: String,
    #[serde(default)]
    pub verified_repo_orgs: Vec<String>,
    #[serde(default)]
    pub trusted_domains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UnifiedTrustedCatalogs {
    pub npm: NpmCatalog,
    pub pypi: PypiCatalog,
    pub browser_ext: BrowserExtensionCatalog,
    pub ide_ext: IdeExtensionCatalog,
    pub brew_skills: BrewAndSkillsCatalog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedProviderMatch {
    pub ecosystem: String,
    pub provider_name: String,
    pub matched_identity: String,
    pub verification_proof: String,
    pub verified_repo_orgs: Vec<String>,
    pub trusted_domains: Vec<String>,
}

static CATALOGS: OnceLock<UnifiedTrustedCatalogs> = OnceLock::new();

pub fn global_catalogs() -> &'static UnifiedTrustedCatalogs {
    CATALOGS.get_or_init(load_catalogs)
}

pub(super) fn load_catalogs() -> UnifiedTrustedCatalogs {
    let custom_dir = std::env::var("ANTIBLUFF_TRUSTED_PROVIDERS_DIR").ok();
    let read_or_default = |filename: &str, embedded: &str| -> String {
        if let Some(ref dir) = custom_dir {
            let p = Path::new(dir).join(filename);
            if let Ok(s) = fs::read_to_string(p) {
                return s;
            }
        }
        embedded.to_string()
    };

    let npm = serde_json::from_str(&read_or_default("npm.json", EMBEDDED_NPM_CATALOG))
        .unwrap_or_default();
    let pypi = serde_json::from_str(&read_or_default("pypi.json", EMBEDDED_PYPI_CATALOG))
        .unwrap_or_default();
    let browser_ext = serde_json::from_str(&read_or_default(
        "browser_extensions.json",
        EMBEDDED_BROWSER_EXT_CATALOG,
    ))
    .unwrap_or_default();
    let ide_ext = serde_json::from_str(&read_or_default(
        "ide_extensions.json",
        EMBEDDED_IDE_EXT_CATALOG,
    ))
    .unwrap_or_default();
    let brew_skills = serde_json::from_str(&read_or_default(
        "homebrew_and_skills.json",
        EMBEDDED_BREW_SKILLS_CATALOG,
    ))
    .unwrap_or_default();

    UnifiedTrustedCatalogs {
        npm,
        pypi,
        browser_ext,
        ide_ext,
        brew_skills,
    }
}
