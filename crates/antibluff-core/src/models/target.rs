//! Target parsing: `npm:pkg@ver`, `pypi:pkg==ver`, local paths, plugin registries.

mod comfyui_sniff;
mod local_sniff;
mod prefix;
mod url;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::Ecosystem;

pub use comfyui_sniff::is_comfyui_workflow_json;
pub use local_sniff::{
    is_agent_plugin_manifest, is_raycast_package_json, plugin_ecosystem_from_manifest_json,
};
pub use url::figma_plugin_id_from;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetSpec {
    pub raw_input: String,
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
    pub source_url: Option<String>,
    pub local_path: Option<PathBuf>,
}

impl TargetSpec {
    /// Parse a user-supplied target string into a structured `TargetSpec`.
    ///
    /// Supported formats:
    /// - `npm:<pkg>[@<version>]` or `https://registry.npmjs.org/...`
    /// - `pypi:<pkg>[==<version>|@<version>]` or `https://pypi.org/project/<pkg>/...`
    /// - `brew:<formula-or-cask>[==<version>]` (preserves `@` in versioned formulae such as
    ///   `brew:openssl@3`, `brew:python@3.12`, `brew:node@20`) or `https://formulae.brew.sh/...`
    /// - `ext:<url-or-id>` or Chrome Web Store / Firefox AMO / Edge Add-ons URLs or `.crx`/`.xpi`
    /// - `obsidian:<plugin-id>[@<version>]` or `https://obsidian.md/plugins?id=<plugin-id>`
    /// - `omz:<plugin>` / `omz:theme/<name>` / `omz:<owner>/<repo>[@<ref>]` or an `ohmyzsh/ohmyzsh` tree URL
    /// - `insomnia:<npm-name>[@<version>]` or `https://insomnia.rest/plugins/<npm-name>`
    /// - `figma:<plugin-id>` or `https://www.figma.com/community/plugin/<id>/...`
    /// - `vscode:<publisher>.<name>[@<version>]` / `vsix:`/`vs:` alias, or a Visual Studio
    ///   Marketplace / Open VSX extension URL, or a local `.vsix` file
    /// - `cursor:<owner>/<repo>[@<ref>]` or a GitHub/GitLab/Bitbucket plugin-repo URL, or a
    ///   local Cursor plugin folder
    /// - Local path to directory, archive, `.crx`, `.whl`, `.vsix`, `.tgz`, or binary
    /// - Any ecosystem prefix whose remainder names an existing absolute path or
    ///   `~`-relative path (`npm:/…/node_modules/lodash`,
    ///   `pypi:/…/site-packages/requests`,
    ///   `vscode:~/.vscode/extensions/ms-python.python-2025.1.0`): scan that on-disk
    ///   copy with that ecosystem's rules, nothing is downloaded. Relative remainders
    ///   stay registry targets, so `npm:express` in a working directory that happens
    ///   to contain `./express` is never redirected.
    pub fn parse(input: &str) -> anyhow::Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Target specification cannot be empty");
        }

        if let Some(spec) = local_sniff::parse_existing_local_path(trimmed) {
            return Ok(spec);
        }
        if let Some(spec) = prefix::parse_prefixed_target(trimmed) {
            return Ok(spec);
        }
        if let Some(spec) = url::parse_url_target(trimmed) {
            return Ok(spec);
        }

        anyhow::bail!(
            "Could not infer ecosystem for '{trimmed}'. Prefix with npm:, pypi:, brew:, ext:, obsidian:, omz:, insomnia:, figma:, vscode:, cursor:, raycast:, nvim:, comfyui:, or pass a valid store URL / local path."
        )
    }

    /// A `TargetSpec` for an existing on-disk artifact classified by an explicit ecosystem
    /// prefix instead of content sniffing. The artifact is scanned in place; the resolved
    /// name and version still come from the unpacked manifests (`infer_package_name_and_version`),
    /// so `npm:/…/node_modules/lodash` reports `lodash`, not the directory name.
    pub(self) fn local_with_ecosystem(
        raw_input: &str,
        ecosystem: Ecosystem,
        path: PathBuf,
    ) -> Self {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw_input)
            .to_string();
        Self {
            raw_input: raw_input.to_string(),
            ecosystem,
            name,
            version: None,
            source_url: None,
            local_path: Some(path),
        }
    }
}
