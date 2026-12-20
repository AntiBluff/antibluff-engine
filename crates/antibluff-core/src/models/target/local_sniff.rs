//! Local filesystem target sniffing and plugin manifest shape detection.

use std::path::{Path, PathBuf};

use super::comfyui_sniff::{
    has_comfyui_png_metadata_hint, is_comfyui_dir, is_comfyui_workflow_json_file,
};
use super::TargetSpec;
use crate::models::Ecosystem;

pub(super) fn parse_existing_local_path(trimmed: &str) -> Option<TargetSpec> {
    let candidate_path = PathBuf::from(trimmed);
    if !candidate_path.exists() {
        return None;
    }

    let ext = candidate_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ecosystem = match ext.as_str() {
        "crx" | "xpi" => Ecosystem::BrowserExtension,
        "whl" => Ecosystem::PyPi,
        "vsix" => Ecosystem::VscodeExtension,
        "zsh-theme" => Ecosystem::OhMyZsh,
        "json" if is_comfyui_workflow_json_file(&candidate_path) => Ecosystem::ComfyUi,
        "png" if has_comfyui_png_metadata_hint(&candidate_path) => Ecosystem::ComfyUi,
        _ if candidate_path.is_dir() => {
            sniff_local_plugin_dir(&candidate_path).unwrap_or(Ecosystem::LocalPath)
        }
        _ if trimmed.to_ascii_lowercase().ends_with(".plugin.zsh") => Ecosystem::OhMyZsh,
        _ => Ecosystem::LocalPath,
    };

    Some(TargetSpec::local_with_ecosystem(
        trimmed,
        ecosystem,
        candidate_path,
    ))
}

/// Recognise an editor/tool plugin folder by the shape of its manifest, so a local upload of an
/// Obsidian, Figma, Insomnia, VS Code, or Cursor plugin gets the matching ecosystem rules.
fn sniff_local_plugin_dir(dir: &Path) -> Option<Ecosystem> {
    let read_json = |name: &str| -> Option<serde_json::Value> {
        let text = std::fs::read_to_string(dir.join(name)).ok()?;
        serde_json::from_str(&text).ok()
    };

    if let Some(manifest) = read_json("manifest.json") {
        if let Some(eco) = plugin_ecosystem_from_manifest_json(&manifest) {
            return Some(eco);
        }
    }
    if let Some(pkg) = read_json("package.json") {
        if pkg.get("insomnia").is_some_and(|v| v.is_object()) {
            return Some(Ecosystem::InsomniaPlugin);
        }
        // A VS Code extension source checkout (`publisher` + `engines.vscode`).
        if pkg.get("publisher").is_some_and(|v| v.is_string())
            && pkg.get("engines").and_then(|e| e.get("vscode")).is_some()
        {
            return Some(Ecosystem::VscodeExtension);
        }
        if is_raycast_package_json(&pkg) {
            return Some(Ecosystem::RaycastExtension);
        }
    }
    // An unpacked `.vsix` carries `extension.vsixmanifest` at the root.
    if dir.join("extension.vsixmanifest").is_file() {
        return Some(Ecosystem::VscodeExtension);
    }
    // A Cursor Plugin carries `.cursor-plugin/plugin.json`; an Agent Plugins bundle carries a
    // root `plugin.json` with the standard's `$schema` (or its component shape).
    if dir.join(".cursor-plugin").join("plugin.json").is_file() {
        return Some(Ecosystem::CursorPlugin);
    }
    if let Some(plugin) = read_json("plugin.json") {
        if is_agent_plugin_manifest(&plugin) {
            return Some(Ecosystem::CursorPlugin);
        }
    }
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".plugin.zsh") || name.ends_with(".zsh-theme") {
            return Some(Ecosystem::OhMyZsh);
        }
    }
    if is_neovim_plugin_dir(dir) {
        return Some(Ecosystem::NeovimPlugin);
    }
    if is_comfyui_dir(dir) {
        return Some(Ecosystem::ComfyUi);
    }
    None
}

/// Whether a `package.json` describes a Raycast extension (`@raycast/api` dependency, Raycast
/// schema, or Raycast `commands` + `author` + `categories` manifest shape).
#[must_use]
pub fn is_raycast_package_json(doc: &serde_json::Value) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };
    if obj
        .get("$schema")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.to_ascii_lowercase().contains("raycast"))
    {
        return true;
    }
    let has_raycast_dep = ["dependencies", "devDependencies"].iter().any(|k| {
        obj.get(*k)
            .and_then(|v| v.as_object())
            .is_some_and(|m| m.contains_key("@raycast/api"))
    });
    if has_raycast_dep {
        return true;
    }
    let has_raycast_commands = obj
        .get("commands")
        .and_then(|v| v.as_array())
        .is_some_and(|cmds| {
            !cmds.is_empty()
                && cmds.iter().any(|c| {
                    c.get("mode")
                        .and_then(|m| m.as_str())
                        .is_some_and(|m| matches!(m, "view" | "no-view" | "menu-bar"))
                })
        });
    has_raycast_commands
        && obj.get("author").is_some_and(|v| v.is_string())
        && obj.get("categories").is_some_and(|v| v.is_array())
}

fn dir_has_ext(dir: &Path, exts: &[&str]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if exts.iter().any(|wanted| *wanted == ext) {
                return true;
            }
        } else if path.is_dir() && dir_has_ext(&path, exts) {
            return true;
        }
    }
    false
}

/// Whether a local directory has a Neovim/Vim plugin runtime layout (`lua/` + runtime dir,
/// or `plugin/` containing `.lua`/`.vim` without being an npm/PyPI/Cargo package).
fn is_neovim_plugin_dir(dir: &Path) -> bool {
    let has_lua_dir = dir.join("lua").is_dir() && dir_has_ext(&dir.join("lua"), &["lua"]);
    let has_plugin_dir =
        dir.join("plugin").is_dir() && dir_has_ext(&dir.join("plugin"), &["lua", "vim"]);
    let has_nvim_runtime_sibling = [
        "plugin", "ftplugin", "autoload", "after", "doc", "syntax", "colors", "queries", "ftdetect",
    ]
    .iter()
    .any(|sub| dir.join(sub).is_dir())
        || dir.join(".nvim.lua").is_file();
    if has_lua_dir && has_nvim_runtime_sibling {
        return true;
    }
    if has_plugin_dir
        && !dir.join("package.json").is_file()
        && !dir.join("pyproject.toml").is_file()
        && !dir.join("Cargo.toml").is_file()
    {
        return true;
    }
    false
}

/// Whether a root `plugin.json` has the Agent Plugins (agent-plugins.org) shape that Cursor
/// loads: the standard's `$schema` identifier, or a plugin `name` plus Cursor/Agent-Plugins
/// component keys (`mcpServers`, `skills`, `rules`, `agents`, `commands`, `hooks`, `variables`)
/// in a document that is not an npm `package.json` (no `dependencies`/`scripts`/`engines`).
#[must_use]
pub fn is_agent_plugin_manifest(doc: &serde_json::Value) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };
    if obj
        .get("$schema")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.contains("agent-plugins.org"))
    {
        return true;
    }
    if !obj.get("name").is_some_and(|v| v.is_string()) {
        return false;
    }
    if obj.contains_key("dependencies")
        || obj.contains_key("devDependencies")
        || obj.contains_key("scripts")
        || obj.contains_key("engines")
        || obj.contains_key("main")
    {
        return false;
    }
    obj.contains_key("mcpServers")
        || obj.contains_key("skills")
        || obj.contains_key("rules")
        || obj.contains_key("agents")
        || obj.contains_key("commands")
        || obj.contains_key("hooks")
        || obj.contains_key("variables")
}

/// Classify a parsed `manifest.json`: Obsidian plugins carry `minAppVersion`; Figma plugins carry
/// `api` + `main` (and usually `editorType` or a numeric `id`). Browser extensions carry
/// `manifest_version` and are deliberately not matched here.
#[must_use]
pub fn plugin_ecosystem_from_manifest_json(manifest: &serde_json::Value) -> Option<Ecosystem> {
    let obj = manifest.as_object()?;
    if obj.contains_key("manifest_version") {
        return None;
    }
    if obj.contains_key("minAppVersion") && obj.contains_key("id") {
        return Some(Ecosystem::ObsidianPlugin);
    }
    let has_api_main = obj.get("api").is_some_and(|v| v.is_string())
        && obj.get("main").is_some_and(|v| v.is_string());
    let figma_hint = obj.contains_key("editorType")
        || obj.contains_key("networkAccess")
        || obj.contains_key("relaunchButtons")
        || obj.contains_key("enablePrivatePluginApi")
        || obj
            .get("id")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()));
    if has_api_main && figma_hint {
        return Some(Ecosystem::FigmaPlugin);
    }
    None
}
