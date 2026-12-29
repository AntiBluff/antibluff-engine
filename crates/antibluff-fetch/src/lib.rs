pub mod brew;
pub mod comfyui;
pub mod cursor;
pub mod extension;
pub mod figma;
pub mod github;
pub mod insomnia;
pub mod neovim;
pub mod npm;
pub mod obsidian;
pub mod ohmyzsh;
pub mod pypi;
pub mod raycast;
mod registry_meta;
pub mod vsix;

mod classify;
mod http;
mod inventory;
mod local;
mod releases;
mod unpack;
mod versions;

use antibluff_core::{Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

pub(crate) const MAX_SINGLE_FILE_BYTES: u64 = 128 * 1024 * 1024; // 128 MB
pub(crate) const MAX_TOTAL_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024; // 512 MB
/// Default ceiling on total entries unpacked from a single archive to prevent
/// inode-exhaustion zip bombs made of thousands of 0-byte files.
pub const DEFAULT_MAX_ARCHIVE_FILES: usize = 20_000;

/// Maximum number of entries allowed when unpacking a single archive.
/// Configurable via `ANTIBLUFF_MAX_ARCHIVE_FILES` (must be > 0).
pub fn max_archive_files() -> usize {
    std::env::var("ANTIBLUFF_MAX_ARCHIVE_FILES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_ARCHIVE_FILES)
}

pub(crate) use http::send_with_retry;

#[derive(Debug, Clone)]
pub struct FetchConfig {
    pub cache_dir: PathBuf,
    pub force_refresh: bool,
    /// Longest a download may stall: the time allowed to connect, and the time allowed between
    /// two reads of a response. A slow download that keeps moving is not cut off by this; the
    /// whole request is capped by `ANTIBLUFF_FETCH_TOTAL_TIMEOUT_SECS` (default 1800).
    pub timeout_secs: u64,
    /// Also download the release published immediately before the scanned one (registry
    /// targets only) so the engine can diff code and findings against it. Disable with
    /// `ANTIBLUFF_FETCH_PREVIOUS=0`.
    pub fetch_previous_version: bool,
}

impl Default for FetchConfig {
    fn default() -> Self {
        let timeout_secs = std::env::var("ANTIBLUFF_FETCH_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(90);
        let fetch_previous_version = std::env::var("ANTIBLUFF_FETCH_PREVIOUS")
            .map(|v| !matches!(v.trim(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);

        Self {
            cache_dir: antibluff_core::default_cache_dir(),
            force_refresh: false,
            timeout_secs,
            fetch_previous_version,
        }
    }
}

pub struct ArtifactFetcher {
    client: reqwest::Client,
    config: FetchConfig,
}

impl ArtifactFetcher {
    pub fn new(config: FetchConfig) -> Result<Self> {
        fs::create_dir_all(&config.cache_dir).with_context(|| {
            format!(
                "Failed to create cache directory {}",
                config.cache_dir.display()
            )
        })?;
        let client = http::build_http_client(config.timeout_secs)?;
        Ok(Self { client, config })
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn config(&self) -> &FetchConfig {
        &self.config
    }

    /// Fetch and unpack any `TargetSpec` into a content-addressed directory and inventory its files.
    pub async fn fetch(&self, target: &TargetSpec) -> Result<ExtractedArtifact> {
        if let Some(local_path) = &target.local_path {
            return local::fetch_local(self, target, local_path);
        }

        match target.ecosystem {
            Ecosystem::Npm => npm::fetch_npm(self, target).await,
            Ecosystem::PyPi => pypi::fetch_pypi(self, target).await,
            Ecosystem::Homebrew => brew::fetch_brew(self, target).await,
            Ecosystem::BrowserExtension => extension::fetch_extension(self, target).await,
            Ecosystem::ObsidianPlugin => obsidian::fetch_obsidian(self, target).await,
            Ecosystem::OhMyZsh => ohmyzsh::fetch_ohmyzsh(self, target).await,
            Ecosystem::InsomniaPlugin => insomnia::fetch_insomnia(self, target).await,
            Ecosystem::FigmaPlugin => figma::fetch_figma(self, target).await,
            Ecosystem::VscodeExtension => vsix::fetch_vsix(self, target).await,
            Ecosystem::CursorPlugin => cursor::fetch_cursor(self, target).await,
            Ecosystem::RaycastExtension => raycast::fetch_raycast(self, target).await,
            Ecosystem::NeovimPlugin => neovim::fetch_neovim(self, target).await,
            Ecosystem::ComfyUi => comfyui::fetch_comfyui(self, target).await,
            Ecosystem::LocalPath => {
                let p = PathBuf::from(&target.name);
                local::fetch_local(self, target, &p)
            }
        }
    }

    /// Registry metadata for an on-device artifact, without downloading it: the same
    /// provenance map the full fetchers record (publish times, version history, maintainers,
    /// per-release scripts, attestation flags) with every artifact download URL stripped, so
    /// no consumer of the map can fetch a tarball. Supported for npm, Insomnia plugins
    /// (npm packages) and PyPI; `None` for Homebrew and the plugin registries, and whenever
    /// the lookup fails (offline, unknown package) — callers fall back to the pure on-device
    /// scan, exactly as local targets behaved before metadata existed.
    pub async fn fetch_registry_metadata(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
    ) -> Option<BTreeMap<String, Value>> {
        match registry_meta::fetch_registry_metadata(self, ecosystem, name, version).await {
            Ok(mut metadata) => {
                registry_meta::strip_artifact_download_urls(&mut metadata);
                Some(metadata)
            }
            Err(err) => {
                tracing::debug!(
                    "registry metadata for {}@{} ({}): unavailable — scanning purely on-device: {err:#}",
                    name,
                    version,
                    ecosystem
                );
                None
            }
        }
    }

    /// Fetch the release published immediately before `artifact` (as recorded by the registry
    /// fetchers in `metadata.previous_version` / `metadata.previous_download_url`). Returns
    /// `Ok(None)` for local targets, first releases, or when disabled by configuration.
    pub async fn fetch_previous_version(
        &self,
        artifact: &ExtractedArtifact,
    ) -> Result<Option<ExtractedArtifact>> {
        releases::fetch_earlier_release(self, artifact, "previous").await
    }

    /// Fetch the established release of `artifact`: the newest release below it that has been
    /// public for [`ESTABLISHED_RELEASE_MIN_AGE_DAYS`] (`metadata.established_version` /
    /// `metadata.established_download_url`). The fetchers record it only when it is not the
    /// previous release, so `Ok(None)` also means "the previous release is the one to use".
    pub async fn fetch_established_version(
        &self,
        artifact: &ExtractedArtifact,
    ) -> Result<Option<ExtractedArtifact>> {
        releases::fetch_earlier_release(self, artifact, "established").await
    }
}

pub use classify::classify_file_kind;
pub use inventory::{discover_dependencies, inventory_directory};
pub(crate) use unpack::{find_npm_extract_by_integrity, remember_npm_extract};
pub use unpack::{
    safe_unpack_tar_gz, safe_unpack_tar_gz_with_limit, safe_unpack_zip,
    safe_unpack_zip_with_candidates, safe_unpack_zip_with_candidates_and_limit,
    sanitize_relative_path, sha256_bytes, unpack_nested_archives,
};
pub(crate) use versions::{
    established_cutoff, established_release, infer_package_name_and_version, previous_release,
};

#[cfg(test)]
mod file_kind_tests;

#[cfg(test)]
mod inventory_tests;

#[cfg(test)]
mod version_order_tests;
