//! Editor / tool plugin ecosystems: Obsidian, Figma, Insomnia, Oh My Zsh, VS Code, Cursor,
//! Raycast, Neovim.
//!
//! These are artifact-level checks (they correlate a manifest with the code it points at, or
//! scan every shell file of a zsh plugin), so they run once per artifact in
//! `StaticAnalyzer::analyze_artifact` after the per-file pass rather than inside the per-file
//! cache. The plugin kind is detected from the artifact contents, so a local plugin folder gets
//! the same rules as a registry fetch.

use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{Ecosystem, ExtractedArtifact};

pub mod comfyui;
mod cursor;
mod figma;
mod helpers;
mod insomnia;
mod neovim;
mod obsidian;
mod ohmyzsh;
mod raycast;
mod vscode;

use comfyui::*;
use cursor::*;
use figma::*;
use helpers::{
    depth, file_name, finding, locate, locate_suspicious_endpoint, read_json, read_text, root_most,
    slice, strip_js_comments,
};
use insomnia::*;
use neovim::*;
use obsidian::*;
use ohmyzsh::*;
use raycast::*;
use vscode::*;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginKind {
    Obsidian,
    Figma,
    Insomnia,
    OhMyZsh,
    Vscode,
    Cursor,
    Raycast,
    Neovim,
    ComfyUi,
}

/// Classify the artifact by content. The declared ecosystem wins when it is a tool plugin;
/// otherwise manifest shape and file naming decide so uploads of plugin folders are covered.
pub fn detect_plugin_kind(artifact: &ExtractedArtifact) -> Option<PluginKind> {
    match artifact.target.ecosystem {
        Ecosystem::ObsidianPlugin => return Some(PluginKind::Obsidian),
        Ecosystem::FigmaPlugin => return Some(PluginKind::Figma),
        Ecosystem::InsomniaPlugin => return Some(PluginKind::Insomnia),
        Ecosystem::OhMyZsh => return Some(PluginKind::OhMyZsh),
        Ecosystem::VscodeExtension => return Some(PluginKind::Vscode),
        Ecosystem::CursorPlugin => return Some(PluginKind::Cursor),
        Ecosystem::RaycastExtension => return Some(PluginKind::Raycast),
        Ecosystem::NeovimPlugin => return Some(PluginKind::Neovim),
        Ecosystem::ComfyUi => return Some(PluginKind::ComfyUi),
        _ => {}
    }
    // An unpacked or uploaded `.vsix` carries `extension.vsixmanifest`; an extension source
    // checkout carries `engines.vscode` + `publisher` in its `package.json`.
    if artifact
        .files
        .iter()
        .any(|f| f.relative_path == "extension.vsixmanifest")
    {
        return Some(PluginKind::Vscode);
    }
    if let Some(doc) = root_most(&artifact.files, "package.json").and_then(read_json) {
        if doc.get("insomnia").is_some_and(|v| v.is_object()) {
            return Some(PluginKind::Insomnia);
        }
        if doc.get("publisher").is_some_and(|v| v.is_string())
            && doc
                .get("engines")
                .and_then(|e| e.get("vscode"))
                .is_some_and(|v| v.is_string())
        {
            return Some(PluginKind::Vscode);
        }
        if antibluff_core::is_raycast_package_json(&doc) {
            return Some(PluginKind::Raycast);
        }
    }
    // A Cursor Plugin carries `.cursor-plugin/plugin.json`; an Agent Plugins bundle carries a
    // root `plugin.json` in the standard's shape.
    if artifact
        .files
        .iter()
        .any(|f| f.relative_path == ".cursor-plugin/plugin.json")
    {
        return Some(PluginKind::Cursor);
    }
    if let Some(doc) = root_most(&artifact.files, "plugin.json").and_then(read_json) {
        if antibluff_core::is_agent_plugin_manifest(&doc) {
            return Some(PluginKind::Cursor);
        }
    }
    if let Some(doc) = root_most(&artifact.files, "manifest.json").and_then(read_json) {
        match antibluff_core::plugin_ecosystem_from_manifest_json(&doc) {
            Some(Ecosystem::ObsidianPlugin) => return Some(PluginKind::Obsidian),
            Some(Ecosystem::FigmaPlugin) => return Some(PluginKind::Figma),
            _ => {}
        }
    }
    let has_zsh_plugin_files = artifact.files.iter().any(|f| {
        let lower = f.relative_path.to_ascii_lowercase();
        (lower.ends_with(".plugin.zsh") || lower.ends_with(".zsh-theme")) && depth(&lower) <= 1
    });
    if has_zsh_plugin_files {
        return Some(PluginKind::OhMyZsh);
    }
    let has_nvim_lua = artifact.files.iter().any(|f| {
        let lower = f.relative_path.to_ascii_lowercase();
        lower.starts_with("lua/") && lower.ends_with(".lua")
    });
    let has_nvim_runtime = artifact.files.iter().any(|f| {
        let lower = f.relative_path.to_ascii_lowercase();
        (lower.starts_with("plugin/") && (lower.ends_with(".lua") || lower.ends_with(".vim")))
            || lower.starts_with("ftplugin/")
            || lower.starts_with("autoload/")
            || lower.starts_with("after/")
            || lower.starts_with("ftdetect/")
            || lower == ".nvim.lua"
    });
    if has_nvim_lua && has_nvim_runtime {
        return Some(PluginKind::Neovim);
    }
    if is_comfyui_artifact(artifact) {
        return Some(PluginKind::ComfyUi);
    }
    None
}

/// Run the ecosystem rules for whichever plugin kind the artifact is.
pub fn analyze_plugin_artifact(artifact: &ExtractedArtifact) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    match detect_plugin_kind(artifact) {
        Some(PluginKind::Obsidian) => analyze_obsidian(artifact, &mut out),
        Some(PluginKind::Figma) => analyze_figma(artifact, &mut out),
        Some(PluginKind::Insomnia) => analyze_insomnia(artifact, &mut out),
        Some(PluginKind::OhMyZsh) => analyze_ohmyzsh(artifact, &mut out),
        Some(PluginKind::Vscode) => analyze_vscode(artifact, &mut out),
        Some(PluginKind::Cursor) => analyze_cursor(artifact, &mut out),
        Some(PluginKind::Raycast) => analyze_raycast(artifact, &mut out),
        Some(PluginKind::Neovim) => analyze_neovim(artifact, &mut out),
        Some(PluginKind::ComfyUi) => analyze_comfyui(artifact, &mut out),
        None => {}
    }
    out
}
