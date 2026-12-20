//! Extract external workflows and custom-node packs referenced by ComfyUI workflows.

use super::parser::parse_workflow_json;
use super::png::extract_png_comfyui_chunks;
use antibluff_core::ExtractedArtifact;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PNG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REFERENCED_TARGETS: usize = 16;

fn github_repo_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"#)
            .expect("valid github repo regex")
    })
}

fn workflow_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bhttps?://[^\s"'<>\]\)]+\.(?:json|png)(?:\?[^\s"'<>\]\)]*)?"#)
            .expect("valid workflow url regex")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComfyReferencedKind {
    CustomNodeRepo,
    WorkflowUrl,
    LocalWorkflowFile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComfyReferencedTarget {
    pub kind: ComfyReferencedKind,
    /// TargetSpec string (`comfyui:owner/repo@ver`, `comfyui:https://...`, or filesystem path).
    pub target_spec: String,
    /// Human-readable label for finding attribution.
    pub label: String,
}

/// Collect unique custom-node repositories, Comfy Registry slugs, remote workflow URLs,
/// and local sibling workflow files referenced by ComfyUI workflows in `artifact`.
pub fn extract_comfyui_referenced_targets(
    artifact: &ExtractedArtifact,
) -> Vec<ComfyReferencedTarget> {
    let mut repo_versions: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut cnr_only: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut workflow_urls: BTreeSet<String> = BTreeSet::new();
    let mut local_rel_refs: BTreeSet<String> = BTreeSet::new();

    for f in &artifact.files {
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.contains("/node_modules/")
            || lower.starts_with("node_modules/")
            || lower.contains("/sources/")
            || lower.starts_with("sources/")
        {
            continue;
        }
        if lower.ends_with(".json") && f.size_bytes > 0 && f.size_bytes <= MAX_JSON_BYTES {
            if let Ok(text) = fs::read_to_string(&f.absolute_path) {
                collect_from_json_str(
                    &text,
                    &mut repo_versions,
                    &mut cnr_only,
                    &mut workflow_urls,
                    &mut local_rel_refs,
                );
            }
        } else if lower.ends_with(".png") && f.size_bytes > 8 && f.size_bytes <= MAX_PNG_BYTES {
            if let Ok(bytes) = fs::read(&f.absolute_path) {
                for (_, payload) in extract_png_comfyui_chunks(&bytes) {
                    collect_from_json_str(
                        &payload,
                        &mut repo_versions,
                        &mut cnr_only,
                        &mut workflow_urls,
                        &mut local_rel_refs,
                    );
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut covered_cnr_names: BTreeSet<String> = BTreeSet::new();

    for (slug, ver) in &repo_versions {
        let repo_name = slug
            .rsplit('/')
            .next()
            .unwrap_or(slug)
            .to_ascii_lowercase();
        covered_cnr_names.insert(repo_name.clone());
        covered_cnr_names.insert(repo_name.replace('_', "-"));
        let target_spec = match ver {
            Some(v) if !v.is_empty() => format!("comfyui:{slug}@{v}"),
            _ => format!("comfyui:{slug}"),
        };
        let label = match ver {
            Some(v) if !v.is_empty() => format!("{slug}@{v}"),
            _ => slug.clone(),
        };
        out.push(ComfyReferencedTarget {
            kind: ComfyReferencedKind::CustomNodeRepo,
            target_spec,
            label,
        });
    }

    for (cnr, ver) in cnr_only {
        let norm = cnr.to_ascii_lowercase().replace('_', "-");
        if covered_cnr_names.contains(&norm) || covered_cnr_names.contains(&cnr.to_ascii_lowercase())
        {
            continue;
        }
        let label = ver
            .as_deref()
            .filter(|v| !v.is_empty())
            .map(|v| format!("{cnr}@{v}"))
            .unwrap_or_else(|| cnr.clone());
        out.push(ComfyReferencedTarget {
            kind: ComfyReferencedKind::CustomNodeRepo,
            target_spec: format!("https://registry.comfy.org/nodes/{cnr}"),
            label,
        });
    }

    let top_url = artifact.target.source_url.as_deref().unwrap_or("");
    for url in workflow_urls {
        if url == top_url {
            continue;
        }
        out.push(ComfyReferencedTarget {
            kind: ComfyReferencedKind::WorkflowUrl,
            target_spec: format!("comfyui:{url}"),
            label: url,
        });
    }

    // Resolve local sibling/relative workflow `.json`/`.png` references if the target is a local file.
    if let Some(local_path) = &artifact.target.local_path {
        if let Some(base_dir) = if local_path.is_file() {
            local_path.parent()
        } else {
            Some(local_path.as_path())
        } {
            let existing: BTreeSet<&str> = artifact
                .files
                .iter()
                .map(|f| f.relative_path.as_str())
                .collect();
            let base_canon = fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
            for rel in local_rel_refs {
                if rel.contains("..") || PathBuf::from(&rel).is_absolute() {
                    continue;
                }
                if existing.contains(rel.as_str()) {
                    continue;
                }
                let candidate = base_dir.join(&rel);
                if candidate.is_file() {
                    if let Ok(canon) = fs::canonicalize(&candidate) {
                        if canon.starts_with(&base_canon) {
                            out.push(ComfyReferencedTarget {
                                kind: ComfyReferencedKind::LocalWorkflowFile,
                                target_spec: canon.to_string_lossy().into_owned(),
                                label: rel,
                            });
                        }
                    }
                }
            }
        }
    }

    out.truncate(MAX_REFERENCED_TARGETS);
    out
}

fn collect_from_json_str(
    raw: &str,
    repo_versions: &mut BTreeMap<String, Option<String>>,
    cnr_only: &mut BTreeMap<String, Option<String>>,
    workflow_urls: &mut BTreeSet<String>,
    local_rel_refs: &mut BTreeSet<String>,
) {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return;
    }
    let Ok(doc) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    let Some(wf) = parse_workflow_json(&doc) else {
        return;
    };

    for node in &wf.nodes {
        if let Some(ref aux) = node.aux_id {
            let slug = aux.trim().trim_end_matches(".git").to_string();
            if slug.contains('/') && !slug.contains("..") {
                let entry = repo_versions.entry(slug).or_insert(None);
                if entry.is_none() {
                    *entry = node.ver.clone();
                }
            }
        } else if let Some(ref cnr) = node.cnr_id {
            let cnr_trimmed = cnr.trim();
            if !cnr_trimmed.is_empty() && !cnr_trimmed.eq_ignore_ascii_case("comfy-core") {
                let entry = cnr_only.entry(cnr_trimmed.to_string()).or_insert(None);
                if entry.is_none() {
                    *entry = node.ver.clone();
                }
            }
        }

        for param in &node.params {
            for m in github_repo_re().find_iter(&param.value) {
                if let Some(caps) = github_repo_re().captures(m.as_str()) {
                    let slug = caps[1]
                        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
                        .trim_end_matches(".git")
                        .to_string();
                    if slug.contains('/') {
                        repo_versions.entry(slug).or_insert(None);
                    }
                }
            }
            for m in workflow_url_re().find_iter(&param.value) {
                let url = m.as_str().to_string();
                let lower = url.to_ascii_lowercase();
                if !lower.starts_with("http://127.0.0.1")
                    && !lower.starts_with("http://localhost")
                    && !lower.starts_with("https://127.0.0.1")
                    && !lower.starts_with("https://localhost")
                {
                    workflow_urls.insert(url);
                }
            }
            let val_lower = param.value.to_ascii_lowercase();
            let key_lower = param.key.to_ascii_lowercase();
            if (val_lower.ends_with(".json") || (key_lower == "workflow" && val_lower.ends_with(".png")))
                && !val_lower.starts_with("http://")
                && !val_lower.starts_with("https://")
                && !param.value.contains('\n')
            {
                local_rel_refs.insert(param.value.clone());
            }
        }
    }
}
