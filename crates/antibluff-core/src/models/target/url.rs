//! URL-based target ecosystem inference and ID extraction helpers.

use super::TargetSpec;
use crate::models::Ecosystem;

pub(super) fn parse_url_target(trimmed: &str) -> Option<TargetSpec> {
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if lower.contains("obsidian.md/plugins") {
        let id = url_query_param(trimmed, "id").unwrap_or_else(|| {
            trimmed
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(trimmed)
                .to_string()
        });
        return Some(url_spec(trimmed, Ecosystem::ObsidianPlugin, id));
    }

    if lower.contains("github.com/ohmyzsh/ohmyzsh/") {
        if let Some(name) = omz_name_from_tree_url(trimmed) {
            return Some(url_spec(trimmed, Ecosystem::OhMyZsh, name));
        }
    }

    if lower.contains("github.com/raycast/extensions/") {
        if let Some(name) = raycast_name_from_tree_url(trimmed) {
            return Some(url_spec(trimmed, Ecosystem::RaycastExtension, name));
        }
    }

    if lower.contains("raycast.com/") {
        if let Some(name) = raycast_name_from_store_url(trimmed) {
            return Some(url_spec(trimmed, Ecosystem::RaycastExtension, name));
        }
    }

    if lower.contains("insomnia.rest/plugins/") {
        let name = trimmed
            .split("/plugins/")
            .nth(1)
            .unwrap_or("")
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_string();
        if !name.is_empty() {
            return Some(url_spec(trimmed, Ecosystem::InsomniaPlugin, name));
        }
    }

    if lower.contains("figma.com/community/plugin/") {
        if let Some(id) = figma_plugin_id_from(trimmed) {
            return Some(url_spec(trimmed, Ecosystem::FigmaPlugin, id));
        }
    }

    if lower.contains("registry.comfy.org/nodes/") || lower.contains("comfyregistry.org/nodes/") {
        if let Some(slug) = comfy_node_slug_from(trimmed) {
            return Some(url_spec(trimmed, Ecosystem::ComfyUi, slug));
        }
    }

    // Visual Studio Marketplace item page:
    // `https://marketplace.visualstudio.com/items?itemName=<publisher>.<name>`
    if lower.contains("marketplace.visualstudio.com/") {
        let name = url_query_param(trimmed, "itemName")
            .or_else(|| {
                trimmed
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .filter(|s| s.contains('.'))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| trimmed.to_string());
        return Some(url_spec(trimmed, Ecosystem::VscodeExtension, name));
    }

    // Open VSX registry: `https://open-vsx.org/extension/<namespace>/<name>` or
    // `https://open-vsx.org/api/<namespace>/<name>[/<version>]`.
    if lower.contains("open-vsx.org/") {
        if let Some(id) = openvsx_unique_id_from(trimmed) {
            return Some(url_spec(trimmed, Ecosystem::VscodeExtension, id));
        }
    }

    // Any direct `.vsix` download link.
    if lower.ends_with(".vsix") {
        return Some(url_spec(
            trimmed,
            Ecosystem::VscodeExtension,
            trimmed.to_string(),
        ));
    }

    if lower.contains("chromewebstore.google.com")
        || lower.contains("chrome.google.com/webstore")
        || lower.contains("addons.mozilla.org")
        || lower.contains("microsoftedge.microsoft.com/addons")
        || lower.ends_with(".crx")
        || lower.ends_with(".xpi")
    {
        return Some(url_spec(
            trimmed,
            Ecosystem::BrowserExtension,
            trimmed.to_string(),
        ));
    }

    if lower.contains("npmjs.com") || lower.contains("registry.npmjs.org") {
        return Some(url_spec(trimmed, Ecosystem::Npm, trimmed.to_string()));
    }

    if lower.contains("pypi.org") || lower.contains("files.pythonhosted.org") {
        return Some(url_spec(trimmed, Ecosystem::PyPi, trimmed.to_string()));
    }

    if lower.contains("formulae.brew.sh") || lower.contains("ghcr.io/v2/homebrew") {
        return Some(url_spec(trimmed, Ecosystem::Homebrew, trimmed.to_string()));
    }

    None
}

fn url_spec(raw_url: &str, ecosystem: Ecosystem, name: String) -> TargetSpec {
    TargetSpec {
        raw_input: raw_url.to_string(),
        ecosystem,
        name,
        version: None,
        source_url: Some(raw_url.to_string()),
        local_path: None,
    }
}

/// Extract the numeric plugin id from a Figma Community URL or a bare id.
#[must_use]
pub fn figma_plugin_id_from(input: &str) -> Option<String> {
    let s = input.trim();
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        return Some(s.to_string());
    }
    let after = s.split("/community/plugin/").nth(1)?;
    let id: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!id.is_empty()).then_some(id)
}

/// `<namespace>.<name>` from an Open VSX URL: `open-vsx.org/extension/<ns>/<name>` or
/// `open-vsx.org/api/<ns>/<name>[/<version>]`.
fn openvsx_unique_id_from(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let after = path.split("/extension/").nth(1).or_else(|| {
        path.split("open-vsx.org/api/")
            .nth(1)
            .filter(|s| !s.is_empty())
    })?;
    let mut parts = after.trim_end_matches('/').split('/');
    let ns = parts.next()?.trim();
    let name = parts.next()?.trim();
    if ns.is_empty() || name.is_empty() || name.contains('/') {
        return None;
    }
    Some(format!("{ns}.{name}"))
}

fn url_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key && !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

/// `https://github.com/ohmyzsh/ohmyzsh/tree/master/plugins/git` -> `git`,
/// `.../blob/master/themes/agnoster.zsh-theme` -> `theme/agnoster`.
fn omz_name_from_tree_url(url: &str) -> Option<String> {
    let path = url.split("github.com/ohmyzsh/ohmyzsh/").nth(1)?;
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // tree/<ref>/plugins/<name> or blob/<ref>/themes/<name>.zsh-theme
    let kind_idx = segments
        .iter()
        .position(|s| *s == "plugins" || *s == "themes")?;
    let name = segments.get(kind_idx + 1)?;
    if segments[kind_idx] == "themes" {
        Some(format!("theme/{}", name.trim_end_matches(".zsh-theme")))
    } else {
        Some((*name).to_string())
    }
}

/// `https://github.com/raycast/extensions/tree/main/extensions/linear` -> `linear`.
fn raycast_name_from_tree_url(url: &str) -> Option<String> {
    let path = url.split("github.com/raycast/extensions/").nth(1)?;
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let idx = segments.iter().position(|s| *s == "extensions")?;
    let name = segments.get(idx + 1)?;
    (!name.is_empty()).then(|| (*name).to_string())
}

/// `https://www.raycast.com/<author>/<extension>` -> `<extension>`.
fn raycast_name_from_store_url(url: &str) -> Option<String> {
    let after = url.split("raycast.com/").nth(1)?;
    let path = after.split(['?', '#']).next().unwrap_or(after);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return None;
    }
    let first = segments[0].to_ascii_lowercase();
    if matches!(
        first.as_str(),
        "blog" | "changelog" | "docs" | "pricing" | "pro" | "teams" | "store" | "core-features"
    ) {
        return None;
    }
    let ext = segments[1].trim();
    (!ext.is_empty()).then(|| ext.to_string())
}

/// `https://registry.comfy.org/nodes/<slug>` -> `<slug>`.
fn comfy_node_slug_from(url: &str) -> Option<String> {
    let after = url.split("/nodes/").nth(1)?;
    let slug = after
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    (!slug.is_empty()).then(|| slug.to_string())
}
