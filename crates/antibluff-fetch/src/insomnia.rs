//! Insomnia REST client plugins.
//!
//! Insomnia plugins are ordinary npm packages whose `package.json` carries an `insomnia` object
//! (`name`, `displayName`, `description`). Insomnia installs them with `npm install` into its
//! `plugins/` directory and `require()`s the entry point inside the Electron main process, so the
//! plugin runs with full Node.js filesystem and network access. The npm fetcher does the work;
//! this module only records the Insomnia-specific manifest.

use crate::{npm, ArtifactFetcher};
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::fs;

pub async fn fetch_insomnia(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    let mut artifact = npm::fetch_npm(fetcher, target).await?;
    annotate_insomnia_manifest(&mut artifact);
    Ok(artifact)
}

/// Read `package.json.insomnia` from the unpacked tarball and record whether the package really
/// declares itself as an Insomnia plugin.
pub fn annotate_insomnia_manifest(artifact: &mut ExtractedArtifact) {
    let mut pkg_jsons: Vec<_> = artifact
        .files
        .iter()
        .filter(|f| {
            let rel = f.relative_path.as_str();
            rel.rsplit('/').next() == Some("package.json")
                && !rel.contains("/node_modules/")
                && !rel.starts_with("node_modules/")
        })
        .collect();
    pkg_jsons.sort_by_key(|f| f.relative_path.matches('/').count());

    let mut insomnia_manifest: Option<Value> = None;
    if let Some(pf) = pkg_jsons.first() {
        if let Ok(txt) = fs::read_to_string(&pf.absolute_path) {
            if let Ok(doc) = serde_json::from_str::<Value>(&txt) {
                insomnia_manifest = doc.get("insomnia").cloned();
            }
        }
    }
    let is_plugin = insomnia_manifest.as_ref().is_some_and(|v| v.is_object());
    artifact
        .metadata
        .insert("is_insomnia_plugin".to_string(), Value::Bool(is_plugin));
    if let Some(m) = insomnia_manifest {
        artifact.metadata.insert("insomnia_manifest".to_string(), m);
    }
}
