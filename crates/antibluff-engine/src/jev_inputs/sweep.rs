//! Second-round sweep: code and script files that no first-round slice showed in full.

use super::capabilities::{capabilities_of_lower, capability_score, has_acting_capability_marker};
use super::is_strong;
use antibluff_core::{ExtractedArtifact, FileKind, Finding};
use antibluff_llm::jev::AuditUnit;
use std::collections::{HashMap, HashSet};
use std::fs;

/// Largest file the sweep reads.
const SWEEP_MAX_FILE_BYTES: u64 = 1_500_000;

#[derive(Debug, Default)]
pub struct Sweep {
    /// Files to ask Jev about, most capable first.
    pub units: Vec<AuditUnit>,
    /// Capable files that did not fit in the budget. They are not read and do not block a
    /// clearance.
    pub left_out: usize,
}

/// Code and script files that no first-round unit showed in full. The static engine only
/// slices files its own rules fire on, so a payload in a file that trips no rule is never
/// shown to an auditor otherwise.
///
/// Files a strong static finding points at are taken first, then the most capable, the smaller
/// first among equals, while they fit in `budget` bytes. One that does not fit is left out
/// rather than cut: half a file cannot be cleared anyway. A file with no capability is sent
/// only when a strong static finding points at it.
pub fn sweep_units(
    artifact: &ExtractedArtifact,
    shown_units: &[AuditUnit],
    prior: &[Finding],
    budget: usize,
) -> Sweep {
    let mut shown: HashMap<&str, usize> = HashMap::new();
    for unit in shown_units {
        let seen = shown.entry(unit.file_path.as_str()).or_default();
        *seen = (*seen).max(unit.code.len());
    }

    let strong_files: HashSet<&str> = prior
        .iter()
        .filter(|f| is_strong(f))
        .filter_map(|f| f.file_path.as_deref())
        .collect();
    let html_delivery = antibluff_static::html_delivery_paths(artifact);
    let mut seen_large_shas: HashSet<&str> = HashSet::new();

    let mut candidates: Vec<(usize, AuditUnit)> = Vec::new();
    for file in &artifact.files {
        let lower = file.relative_path.to_ascii_lowercase();
        let is_html_deliverable = html_delivery.contains(&file.relative_path);
        let by_extension = [
            ".bat", ".cmd", ".ps1", ".php", ".pl", ".lua", ".vim", ".vbs", ".pth", ".mjs", ".cjs",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext));
        let is_code = matches!(
            file.kind,
            FileKind::JavaScript
                | FileKind::TypeScript
                | FileKind::Python
                | FileKind::Ruby
                | FileKind::Lua
                | FileKind::Shell
        ) || by_extension
            || is_html_deliverable;
        if !is_code
            || lower.ends_with(".d.ts")
            || lower.ends_with(".d.mts")
            || lower.ends_with(".d.cts")
            || lower.ends_with(".map")
            || file.size_bytes == 0
            || file.size_bytes > SWEEP_MAX_FILE_BYTES
        {
            continue;
        }
        if file.size_bytes > 4096
            && !file.sha256.is_empty()
            && !strong_files.contains(file.relative_path.as_str())
            && !seen_large_shas.insert(file.sha256.as_str())
        {
            continue;
        }
        let Ok(bytes) = fs::read(&file.absolute_path) else {
            continue;
        };
        let Some(norm) =
            antibluff_static::deobfuscate::normalize_source_bytes(&file.relative_path, &bytes)
        else {
            continue;
        };
        let text = antibluff_static::deobfuscate::collapse_horizontal_whitespace(&norm.text);
        // Already shown whole (or nearly) by a slice: nothing new to see.
        if shown
            .get(file.relative_path.as_str())
            .is_some_and(|seen| *seen * 10 >= text.len() * 9)
        {
            continue;
        }
        let strong_static_linked = strong_files.contains(file.relative_path.as_str());
        // A vendored dependency tree inside the artifact (`node_modules/<dep>/…`) is a
        // package of its own — only read a vendored file when a strong static finding points at it.
        let is_vendored_tree =
            lower.contains("/node_modules/") || lower.starts_with("node_modules/");
        if is_vendored_tree && !strong_static_linked {
            continue;
        }
        // Zero-trigger sweep gating: without a call-shaped network/exec primitive or a
        // credential path, the file cannot act, whatever its string tables name.
        let lower_text = text.to_lowercase();
        if !strong_static_linked && !has_acting_capability_marker(&lower_text) {
            continue;
        }
        let caps = capabilities_of_lower(&lower_text);
        let score = capability_score(&caps);
        let caps: Vec<String> = caps.into_iter().map(str::to_string).collect();
        let trigger_reason = if caps.is_empty() {
            "Referenced by a strong static finding".to_string()
        } else {
            format!(
                "No static rule singled this file out; it is reviewed because it can do: {}",
                caps.join(", ")
            )
        };
        candidates.push((
            score,
            AuditUnit {
                id: format!("sweep-{}", file.relative_path),
                file_path: file.relative_path.clone(),
                language: format!("{:?}", file.kind),
                start_line: 1,
                end_line: text.lines().count().max(1),
                trigger_reason,
                sources: Vec::new(),
                sinks: caps,
                strong_static_linked,
                code: text,
                code_truncated: false,
                swept: true,
            },
        ));
    }

    // A file a strong static finding points at goes first, whatever it can do.
    candidates.sort_by(|a, b| {
        b.1.strong_static_linked
            .cmp(&a.1.strong_static_linked)
            .then(b.0.cmp(&a.0))
            .then(a.1.code.len().cmp(&b.1.code.len()))
    });
    let mut sweep = Sweep::default();
    let mut budget = budget;
    for (score, unit) in candidates {
        if score == 0 && !unit.strong_static_linked {
            continue;
        }
        if unit.code.len() <= budget {
            budget -= unit.code.len();
            sweep.units.push(unit);
        } else {
            sweep.left_out += 1;
        }
    }
    sweep
}
