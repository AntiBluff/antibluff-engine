//! ComfyUI workflow (JSON & PNG metadata) and custom-node pack static analyzer.

mod custom_node_rules;
mod parser;
mod png;
mod refs;
mod web_rules;
mod workflow_rules;

pub use refs::{extract_comfyui_referenced_targets, ComfyReferencedKind, ComfyReferencedTarget};

use crate::manifests::ManifestAnalysisOutput;
use crate::StaticScanOutput;
use antibluff_core::ExtractedArtifact;
use serde_json::Value;
use std::fs;

const MAX_WORKFLOW_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_WORKFLOW_PNG_BYTES: u64 = 64 * 1024 * 1024;

/// Scan any ComfyUI workflow `.json` files and PNG-embedded (`workflow`/`prompt`) metadata
/// present anywhere in `artifact`.
pub(crate) fn analyze_workflows_in_artifact(
    artifact: &ExtractedArtifact,
    combined: &mut StaticScanOutput,
) {
    let mut out = ManifestAnalysisOutput::default();
    for f in &artifact.files {
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.contains("/node_modules/")
            || lower.starts_with("node_modules/")
            || lower.contains("/sources/")
            || lower.starts_with("sources/")
            || lower.ends_with("package_info-")
        {
            continue;
        }
        if lower.ends_with(".json") && f.size_bytes > 0 && f.size_bytes <= MAX_WORKFLOW_JSON_BYTES {
            let Ok(text) = fs::read_to_string(&f.absolute_path) else {
                continue;
            };
            let trimmed = text.trim_start_matches('\u{feff}').trim_start();
            if !trimmed.starts_with('{') {
                continue;
            }
            let Ok(doc) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if let Some(wf) = parser::parse_workflow_json(&doc) {
                workflow_rules::analyze_parsed_workflow(&f.relative_path, &wf, &mut out);
            }
        } else if lower.ends_with(".png")
            && f.size_bytes > 8
            && f.size_bytes <= MAX_WORKFLOW_PNG_BYTES
        {
            let Ok(bytes) = fs::read(&f.absolute_path) else {
                continue;
            };
            let chunks = png::extract_png_comfyui_chunks(&bytes);
            if chunks.is_empty() {
                continue;
            }
            // Prefer `workflow` over `prompt` if both exist in the same PNG so identical nodes are
            // not reported twice; still inspect `prompt` if `workflow` is absent or fails to parse.
            let mut parsed_any = false;
            for (chunk_kind, payload) in chunks {
                if parsed_any && chunk_kind == "prompt" {
                    continue;
                }
                let trimmed = payload.trim_start_matches('\u{feff}').trim_start();
                if let Ok(doc) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(wf) = parser::parse_workflow_json(&doc) {
                        let vpath = format!("{}#{chunk_kind}", f.relative_path);
                        workflow_rules::analyze_parsed_workflow(&vpath, &wf, &mut out);
                        parsed_any = true;
                    }
                }
            }
        }
    }
    combined.findings.append(&mut out.findings);
    combined
        .suspicious_slices
        .append(&mut out.suspicious_slices);
}

/// Whether `artifact` is a ComfyUI custom-node pack or carries ComfyUI workflows.
pub fn is_comfyui_artifact(artifact: &ExtractedArtifact) -> bool {
    custom_node_rules::is_comfyui_custom_node_pack(artifact)
}

/// Run ComfyUI custom-node Python checks (`install.py`, `PromptServer` routes, unsafe `torch.load`)
/// and frontend `WEB_DIRECTORY` JavaScript extension checks.
pub(super) fn analyze_comfyui(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    if custom_node_rules::is_comfyui_custom_node_pack(artifact) {
        custom_node_rules::analyze_custom_node_pack(artifact, out);
        web_rules::analyze_custom_node_web_extensions(artifact, out);
    }
}
