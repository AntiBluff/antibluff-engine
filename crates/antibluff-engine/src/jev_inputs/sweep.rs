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

/// Returns true when a relative path points at a test, spec, fixture, mock, or example file.
fn is_test_or_fixture_path(lower_path: &str) -> bool {
    let segments: Vec<&str> = lower_path.split('/').collect();
    if segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .any(|seg| {
            matches!(
                *seg,
                "test"
                    | "tests"
                    | "__tests__"
                    | "spec"
                    | "specs"
                    | "fixture"
                    | "fixtures"
                    | "example"
                    | "examples"
                    | "__mocks__"
                    | "mocks"
            )
        })
    {
        return true;
    }
    let file_name = segments.last().copied().unwrap_or("");
    file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.ends_with("_test.py")
        || (file_name.starts_with("test_") && file_name.ends_with(".py"))
}

/// Returns true when a relative path looks like a package entrypoint, bootstrap, or
/// install-time script that attackers commonly target in compromised libraries.
fn is_high_risk_entrypoint_path(lower_path: &str) -> bool {
    if lower_path.ends_with(".pth") {
        return true;
    }
    let segments: Vec<&str> = lower_path.split('/').collect();
    let file_name = segments.last().copied().unwrap_or("");
    let stem = file_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(file_name);
    let in_bin = segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .any(|seg| *seg == "bin" || *seg == "scripts");
    let is_root_entry = segments.len() <= 2
        && matches!(
            stem,
            "index" | "main" | "cli" | "setup" | "__init__" | "__main__"
        );
    let is_hook_name = matches!(
        stem,
        "install" | "preinstall" | "postinstall" | "uninstall" | "prepare" | "bootstrap"
    );
    in_bin || is_root_entry || is_hook_name
}

/// Code and script files that no first-round unit showed in full. The static engine only
/// slices files its own rules fire on, so a payload in a file that trips no rule is never
/// shown to an auditor otherwise.
///
/// Files a strong static finding points at are taken first, then files with any static finding,
/// then production entrypoints and the most capable files, the smaller first among equals,
/// while they fit in `budget` bytes. One that does not fit is left out rather than cut: half a
/// file cannot be cleared anyway. A file with no capability is sent only when a strong static
/// finding points at it.
#[cfg(test)]
pub fn sweep_units(
    artifact: &ExtractedArtifact,
    shown_units: &[AuditUnit],
    prior: &[Finding],
    budget: usize,
) -> Sweep {
    sweep_units_with_limit(artifact, shown_units, prior, budget, 0)
}

/// Same as [`sweep_units`], additionally capping the number of swept files to `max_files`
/// when `max_files > 0`. Overflowing candidates are counted in [`Sweep::left_out`].
pub fn sweep_units_with_limit(
    artifact: &ExtractedArtifact,
    shown_units: &[AuditUnit],
    prior: &[Finding],
    budget: usize,
    max_files: usize,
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
    let static_files: HashSet<&str> = prior
        .iter()
        .filter_map(|f| f.file_path.as_deref())
        .collect();
    let html_delivery = antibluff_static::html_delivery_paths(artifact);
    let mut seen_large_shas: HashSet<&str> = HashSet::new();

    struct SweepCandidate {
        any_static_linked: bool,
        is_test_or_fixture: bool,
        is_entrypoint: bool,
        score: usize,
        unit: AuditUnit,
    }

    let mut candidates: Vec<SweepCandidate> = Vec::new();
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
        let any_static_linked = static_files.contains(file.relative_path.as_str());
        let is_test_or_fixture = is_test_or_fixture_path(&lower);
        let is_entrypoint = is_high_risk_entrypoint_path(&lower);
        candidates.push(SweepCandidate {
            any_static_linked,
            is_test_or_fixture,
            is_entrypoint,
            score,
            unit: AuditUnit {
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
        });
    }

    // Files a strong static finding points at go first, then files with any static finding,
    // then production files ahead of tests/fixtures, then entrypoints/install scripts, then
    // highest capability score, then smallest file.
    candidates.sort_by(|a, b| {
        b.unit
            .strong_static_linked
            .cmp(&a.unit.strong_static_linked)
            .then(b.any_static_linked.cmp(&a.any_static_linked))
            .then(a.is_test_or_fixture.cmp(&b.is_test_or_fixture))
            .then(b.is_entrypoint.cmp(&a.is_entrypoint))
            .then(b.score.cmp(&a.score))
            .then(a.unit.code.len().cmp(&b.unit.code.len()))
    });
    let mut sweep = Sweep::default();
    let mut budget = budget;
    for candidate in candidates {
        if candidate.score == 0 && !candidate.unit.strong_static_linked {
            continue;
        }
        let within_file_cap = max_files == 0 || sweep.units.len() < max_files;
        if within_file_cap && candidate.unit.code.len() <= budget {
            budget -= candidate.unit.code.len();
            sweep.units.push(candidate.unit);
        } else {
            sweep.left_out += 1;
        }
    }
    sweep
}
