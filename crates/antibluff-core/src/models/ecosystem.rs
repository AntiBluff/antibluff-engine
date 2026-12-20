//! Package ecosystems (npm, PyPI, Homebrew, browser/IDE plugins) and ecosystem sniffing.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Npm,
    PyPi,
    Homebrew,
    BrowserExtension,
    /// Obsidian community plugin (`obsidianmd/obsidian-releases` registry, GitHub release assets)
    ObsidianPlugin,
    /// Oh My Zsh plugin or theme (built-in `ohmyzsh/ohmyzsh` tree or third-party `owner/repo`)
    OhMyZsh,
    /// Insomnia REST client plugin (an npm package carrying an `insomnia` manifest key)
    InsomniaPlugin,
    /// Figma Community plugin (manifest from the Community versions API, or a local plugin folder)
    FigmaPlugin,
    /// Visual Studio / VS Code marketplace extension: a `.vsix` from the Visual Studio
    /// Marketplace, Open VSX, a direct URL, or a local `.vsix` file / extension folder.
    VscodeExtension,
    /// Cursor plugin: a `.cursor-plugin/plugin.json` (Cursor) or Agent Plugins root
    /// `plugin.json` bundle fetched from a Git repository, or a local plugin folder.
    CursorPlugin,
    /// Raycast extension (`raycast/extensions` store monorepo, third-party Git repo, or local folder)
    RaycastExtension,
    /// Neovim / Vim plugin (GitHub/GitLab/Bitbucket repository or local `lua/`/`plugin/` folder)
    NeovimPlugin,
    /// ComfyUI workflow (`.json` / `.png` metadata) or custom node pack
    ComfyUi,
    LocalPath,
}

impl Ecosystem {
    pub fn osv_name(&self) -> Option<&'static str> {
        match self {
            Ecosystem::Npm => Some("npm"),
            Ecosystem::PyPi => Some("PyPI"),
            // Insomnia plugins are published to the npm registry, so npm advisories apply.
            Ecosystem::InsomniaPlugin => Some("npm"),
            Ecosystem::Homebrew
            | Ecosystem::BrowserExtension
            | Ecosystem::ObsidianPlugin
            | Ecosystem::OhMyZsh
            | Ecosystem::FigmaPlugin
            | Ecosystem::VscodeExtension
            | Ecosystem::CursorPlugin
            | Ecosystem::RaycastExtension
            | Ecosystem::NeovimPlugin
            | Ecosystem::ComfyUi
            | Ecosystem::LocalPath => None,
        }
    }

    /// Whether this ecosystem is an editor/tool plugin whose runtime is a host application
    /// rather than a package manager (`obsidian`, `omz`, `insomnia`, `figma`, `vscode`,
    /// `cursor`).
    pub fn is_tool_plugin(&self) -> bool {
        matches!(
            self,
            Ecosystem::ObsidianPlugin
                | Ecosystem::OhMyZsh
                | Ecosystem::InsomniaPlugin
                | Ecosystem::FigmaPlugin
                | Ecosystem::VscodeExtension
                | Ecosystem::CursorPlugin
                | Ecosystem::RaycastExtension
                | Ecosystem::NeovimPlugin
                | Ecosystem::ComfyUi
        )
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ecosystem::Npm => write!(f, "npm"),
            Ecosystem::PyPi => write!(f, "pypi"),
            Ecosystem::Homebrew => write!(f, "brew"),
            Ecosystem::BrowserExtension => write!(f, "browser-extension"),
            Ecosystem::ObsidianPlugin => write!(f, "obsidian"),
            Ecosystem::OhMyZsh => write!(f, "omz"),
            Ecosystem::InsomniaPlugin => write!(f, "insomnia"),
            Ecosystem::FigmaPlugin => write!(f, "figma"),
            Ecosystem::VscodeExtension => write!(f, "vscode"),
            Ecosystem::CursorPlugin => write!(f, "cursor"),
            Ecosystem::RaycastExtension => write!(f, "raycast"),
            Ecosystem::NeovimPlugin => write!(f, "nvim"),
            Ecosystem::ComfyUi => write!(f, "comfyui"),
            Ecosystem::LocalPath => write!(f, "local"),
        }
    }
}
