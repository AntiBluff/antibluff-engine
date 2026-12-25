//! Explicit ecosystem-prefix parsing (`npm:`, `pypi:`, `vscode:`, `cursor:`, ...).

use std::path::PathBuf;

use super::url::figma_plugin_id_from;
use super::TargetSpec;
use crate::models::Ecosystem;

pub(super) fn parse_prefixed_target(trimmed: &str) -> Option<TargetSpec> {
    if let Some(rest) = trimmed.strip_prefix("npm:") {
        return Some(prefixed_name_version(trimmed, rest, Ecosystem::Npm, true));
    }

    if let Some(rest) = trimmed
        .strip_prefix("pypi:")
        .or_else(|| trimmed.strip_prefix("pip:"))
    {
        if let Some(path) = local_path_after_prefix(rest) {
            return Some(TargetSpec::local_with_ecosystem(
                trimmed,
                Ecosystem::PyPi,
                path,
            ));
        }
        let (name, version) = parse_pypi_name_version(rest);
        return Some(TargetSpec {
            raw_input: trimmed.to_string(),
            ecosystem: Ecosystem::PyPi,
            name,
            version,
            source_url: http_source_url(rest),
            local_path: None,
        });
    }

    if let Some(rest) = trimmed
        .strip_prefix("brew:")
        .or_else(|| trimmed.strip_prefix("homebrew:"))
    {
        if let Some(path) = local_path_after_prefix(rest) {
            return Some(TargetSpec::local_with_ecosystem(
                trimmed,
                Ecosystem::Homebrew,
                path,
            ));
        }
        let (name, version) = parse_brew_name_version(rest);
        return Some(TargetSpec {
            raw_input: trimmed.to_string(),
            ecosystem: Ecosystem::Homebrew,
            name,
            version,
            source_url: http_source_url(rest),
            local_path: None,
        });
    }

    if let Some(rest) = trimmed
        .strip_prefix("ext:")
        .or_else(|| trimmed.strip_prefix("extension:"))
        .or_else(|| trimmed.strip_prefix("crx:"))
    {
        if let Some(path) = local_path_after_prefix(rest) {
            return Some(TargetSpec::local_with_ecosystem(
                trimmed,
                Ecosystem::BrowserExtension,
                path,
            ));
        }
        return Some(TargetSpec {
            raw_input: trimmed.to_string(),
            ecosystem: Ecosystem::BrowserExtension,
            name: rest.to_string(),
            version: None,
            source_url: http_source_url(rest),
            local_path: None,
        });
    }

    if let Some(rest) = trimmed.strip_prefix("obsidian:") {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::ObsidianPlugin,
            false,
        ));
    }

    if let Some(rest) = trimmed
        .strip_prefix("omz:")
        .or_else(|| trimmed.strip_prefix("ohmyzsh:"))
        .or_else(|| trimmed.strip_prefix("oh-my-zsh:"))
    {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::OhMyZsh,
            false,
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("insomnia:") {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::InsomniaPlugin,
            false,
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("figma:") {
        if let Some(path) = local_path_after_prefix(rest) {
            return Some(TargetSpec::local_with_ecosystem(
                trimmed,
                Ecosystem::FigmaPlugin,
                path,
            ));
        }
        let id = figma_plugin_id_from(rest).unwrap_or_else(|| rest.trim().to_string());
        return Some(TargetSpec {
            raw_input: trimmed.to_string(),
            ecosystem: Ecosystem::FigmaPlugin,
            name: id,
            version: None,
            source_url: http_source_url(rest),
            local_path: None,
        });
    }

    if let Some(rest) = trimmed
        .strip_prefix("vscode:")
        .or_else(|| trimmed.strip_prefix("vsix:"))
        .or_else(|| trimmed.strip_prefix("vs:"))
        .or_else(|| trimmed.strip_prefix("visualstudio:"))
        .or_else(|| trimmed.strip_prefix("openvsx:"))
    {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::VscodeExtension,
            true,
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("cursor:") {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::CursorPlugin,
            true,
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("raycast:") {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::RaycastExtension,
            true,
        ));
    }

    if let Some(rest) = trimmed
        .strip_prefix("nvim:")
        .or_else(|| trimmed.strip_prefix("neovim:"))
    {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::NeovimPlugin,
            true,
        ));
    }

    if let Some(rest) = trimmed
        .strip_prefix("comfyui:")
        .or_else(|| trimmed.strip_prefix("comfy:"))
    {
        return Some(prefixed_name_version(
            trimmed,
            rest,
            Ecosystem::ComfyUi,
            true,
        ));
    }

    None
}

fn prefixed_name_version(
    raw_input: &str,
    rest: &str,
    ecosystem: Ecosystem,
    allow_http_source: bool,
) -> TargetSpec {
    if let Some(path) = local_path_after_prefix(rest) {
        return TargetSpec::local_with_ecosystem(raw_input, ecosystem, path);
    }
    let (name, version) = parse_name_version(rest);
    TargetSpec {
        raw_input: raw_input.to_string(),
        ecosystem,
        name,
        version,
        source_url: if allow_http_source {
            http_source_url(rest)
        } else {
            None
        },
        local_path: None,
    }
}

fn http_source_url(rest: &str) -> Option<String> {
    (rest.starts_with("http://") || rest.starts_with("https://")).then(|| rest.to_string())
}

/// The remainder of an ecosystem prefix (`npm:<rest>`) when it names an existing absolute
/// or `~`-relative path: that prefix means "scan this on-disk copy with my rules". Relative
/// remainders are registry package names and never reach here.
fn local_path_after_prefix(rest: &str) -> Option<PathBuf> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = if let Some(home_relative) = trimmed.strip_prefix('~') {
        let home = dirs::home_dir()?;
        home.join(home_relative.trim_start_matches(['/', '\\']))
    } else {
        PathBuf::from(trimmed)
    };
    if !path.is_absolute() {
        return None;
    }
    path.exists().then_some(path)
}

fn parse_name_version(input: &str) -> (String, Option<String>) {
    if input.starts_with("http://") || input.starts_with("https://") {
        return (input.to_string(), None);
    }
    // Handle scoped npm packages like @scope/pkg@1.2.3
    if let Some(stripped) = input.strip_prefix('@') {
        if let Some(at_idx) = stripped.rfind('@') {
            let name = format!("@{}", &stripped[..at_idx]);
            let ver = stripped[at_idx + 1..].trim();
            if !ver.is_empty() {
                return (name, Some(ver.to_string()));
            }
        }
        return (input.to_string(), None);
    }
    if let Some((name, ver)) = input.rsplit_once('@') {
        if !name.is_empty() && !ver.is_empty() {
            return (name.to_string(), Some(ver.to_string()));
        }
    }
    (input.to_string(), None)
}

fn parse_pypi_name_version(input: &str) -> (String, Option<String>) {
    if input.starts_with("http://") || input.starts_with("https://") {
        return (input.to_string(), None);
    }
    if let Some((name, ver)) = input.split_once("==") {
        return (name.trim().to_string(), Some(ver.trim().to_string()));
    }
    parse_name_version(input)
}

/// Homebrew formula names may include `@<series>` (e.g., `openssl@3`, `python@3.12`, `node@20`),
/// so `@` is part of the formula name rather than a version pin delimiter. Explicit version pins
/// use `==` (e.g., `brew:openssl@3==3.4.0`).
fn parse_brew_name_version(input: &str) -> (String, Option<String>) {
    let trimmed = input.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return (trimmed.to_string(), None);
    }
    if let Some((name, ver)) = trimmed.split_once("==") {
        let name = name.trim();
        let ver = ver.trim();
        if !name.is_empty() && !ver.is_empty() {
            return (name.to_string(), Some(ver.to_string()));
        }
    }
    (trimmed.to_string(), None)
}
