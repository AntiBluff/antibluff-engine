//! Shared test fixtures for plugin ecosystem tests.

mod comfyui_tests;
mod cursor_tests;
mod ecosystem_tests;
mod raycast_neovim_tests;
mod role_capping_tests;
mod vscode_tests;

use super::*;
use antibluff_core::{ArtifactFile, FileKind, TargetSpec};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn scratch(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "antibluff-plugins-{}-{}-{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn artifact(dir: &Path, ecosystem: Ecosystem, files: &[(&str, &str)]) -> ExtractedArtifact {
    let mut out_files = Vec::new();
    for (rel, content) in files {
        let abs = dir.join(rel);
        if let Some(p) = abs.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&abs, content).unwrap();
        out_files.push(ArtifactFile {
            relative_path: (*rel).to_string(),
            absolute_path: abs,
            size_bytes: content.len() as u64,
            sha256: String::new(),
            kind: antibluff_fetch_kind(rel),
        });
    }
    ExtractedArtifact {
        target: TargetSpec {
            raw_input: "x".into(),
            ecosystem,
            name: "x".into(),
            version: None,
            source_url: None,
            local_path: None,
        },
        resolved_name: "x".into(),
        resolved_version: "1".into(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir.to_path_buf(),
        files: out_files,
        dependencies: vec![],
        metadata: BTreeMap::new(),
    }
}

fn antibluff_fetch_kind(rel: &str) -> FileKind {
    if rel.ends_with(".js") {
        FileKind::JavaScript
    } else if rel.ends_with(".ts") || rel.ends_with(".tsx") {
        FileKind::TypeScript
    } else if rel.ends_with(".py") {
        FileKind::Python
    } else if rel.ends_with(".lua") {
        FileKind::Lua
    } else if rel.ends_with(".zsh") || rel.ends_with(".zsh-theme") || rel.ends_with(".sh") {
        FileKind::Shell
    } else if rel.ends_with("manifest.json") || rel.ends_with("package.json") {
        FileKind::ManifestJson
    } else {
        FileKind::TextOrConfig
    }
}

fn rule_ids(out: &ManifestAnalysisOutput) -> Vec<String> {
    out.findings.iter().map(|f| f.rule_id.clone()).collect()
}
