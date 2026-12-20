//! npm install anomaly detection: missing/empty hook targets and outside-registry dependencies.

use super::{is_remote_dependency_spec, previous_release_dependencies};
use antibluff_core::{Ecosystem, ExtractedArtifact};
use serde_json::Value;
use std::fs;

/// A fact about an npm manifest that reading the package's code cannot reveal, because the code
/// that matters is not in the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallAnomaly {
    /// `install_hook_target_missing`, `install_hook_target_empty` or
    /// `dependency_outside_registry`.
    pub kind: &'static str,
    /// `<hook>: <command>` or `<section>: <name> -> <spec>`.
    pub detail: String,
    /// The manifest the fact was read from.
    pub manifest_path: String,
    /// Hook anomalies: the command carries on when the script fails (`|| true`).
    pub tolerant: bool,
    /// Dependency anomalies: the release this one is compared with, when that release did not
    /// install the dependency from outside the registry.
    pub introduced_since: Option<String>,
}

/// Facts about the top-most `package.json` that the code in the archive cannot explain:
///
/// - an install hook runs a script file that is missing from the package or is empty (the
///   payload was withheld or removed; a legitimate package would simply fail to install);
/// - a dependency is fetched from a git repository or a URL instead of the registry (the code
///   that gets installed is whatever that location serves).
///
/// Hooks whose working directory is unclear (`cd`, `..`) are left alone rather than guessed
/// at. A VS Code extension is skipped: installing a `.vsix` runs neither hooks nor `npm install`.
pub fn npm_install_anomalies(artifact: &ExtractedArtifact) -> Vec<InstallAnomaly> {
    let mut out = Vec::new();
    // Hooks and registry-bypass dependencies are an npm-install concern. A `package.json`
    // inside a wheel or sdist is a vendored frontend: `pip` never runs its scripts or
    // installs its dependencies, and comparing them with the previous PyPI release's
    // Python dependencies makes every remote URL look newly introduced. Local archives
    // and Insomnia plugins are still npm packages — keep them.
    if matches!(
        artifact.target.ecosystem,
        Ecosystem::PyPi
            | Ecosystem::Homebrew
            | Ecosystem::BrowserExtension
            | Ecosystem::ObsidianPlugin
            | Ecosystem::OhMyZsh
            | Ecosystem::FigmaPlugin
            | Ecosystem::VscodeExtension
            | Ecosystem::CursorPlugin
            | Ecosystem::RaycastExtension
            | Ecosystem::NeovimPlugin
            | Ecosystem::ComfyUi
    ) {
        return out;
    }
    let Some(manifest) = artifact
        .files
        .iter()
        .filter(|f| {
            f.relative_path.rsplit('/').next() == Some("package.json")
                && !f.relative_path.contains("node_modules/")
        })
        .min_by_key(|f| (f.relative_path.matches('/').count(), f.relative_path.len()))
    else {
        return out;
    };
    let Some(doc) = fs::read(&manifest.absolute_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return out;
    };
    if doc.get("engines").and_then(|e| e.get("vscode")).is_some()
        || manifest.relative_path.starts_with("extension/")
    {
        return out;
    }
    let dir = manifest
        .relative_path
        .strip_suffix("package.json")
        .unwrap_or_default();
    let size_of = |rel: &str| -> Option<u64> {
        artifact
            .files
            .iter()
            .find(|f| f.relative_path == rel)
            .map(|f| f.size_bytes)
    };

    for hook in ["preinstall", "install", "postinstall"] {
        let Some(command) = doc["scripts"][hook].as_str() else {
            continue;
        };
        if command.contains("cd ") || command.contains("..") {
            continue;
        }
        for segment in command.split(['&', '|', ';']) {
            let mut tokens = segment.split_whitespace();
            let Some(first) = tokens.next() else { continue };
            let target = if ["node", "nodejs", "sh", "bash", "python", "python3"].contains(&first) {
                tokens.next().filter(|t| !t.starts_with('-'))
            } else if first.starts_with("./") {
                Some(first)
            } else {
                None
            };
            let Some(target) = target else { continue };
            let rel = format!(
                "{dir}{}",
                target
                    .trim_start_matches("./")
                    .trim_matches(|c| c == '"' || c == '\'')
            );
            let found = [
                rel.clone(),
                format!("{rel}.js"),
                format!("{rel}.cjs"),
                format!("{rel}.mjs"),
                format!("{rel}/index.js"),
            ]
            .iter()
            .find_map(|candidate| size_of(candidate));
            let kind = match found {
                None => "install_hook_target_missing",
                Some(0) => "install_hook_target_empty",
                Some(_) => continue,
            };
            out.push(InstallAnomaly {
                kind,
                detail: format!("{hook}: {command}"),
                manifest_path: manifest.relative_path.clone(),
                tolerant: command.contains("||"),
                introduced_since: None,
            });
        }
    }

    let version = doc
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(&artifact.resolved_version);
    let previous = previous_release_dependencies(artifact, version);
    for section in ["dependencies", "optionalDependencies"] {
        let Some(deps) = doc[section].as_object() else {
            continue;
        };
        for (name, spec) in deps {
            let Some(spec) = spec.as_str() else { continue };
            if !is_remote_dependency_spec(spec) {
                continue;
            }
            let introduced_since = previous.as_ref().and_then(|(release, prev_deps)| {
                let was_remote = prev_deps
                    .get(name)
                    .is_some_and(|earlier| is_remote_dependency_spec(earlier));
                (!was_remote).then(|| release.clone())
            });
            out.push(InstallAnomaly {
                kind: "dependency_outside_registry",
                detail: format!("{section}: {name} -> {spec}"),
                manifest_path: manifest.relative_path.clone(),
                tolerant: false,
                introduced_since,
            });
        }
    }
    out
}
