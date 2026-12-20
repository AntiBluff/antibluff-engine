//! Measurement trace writer for `ANTIBLUFF_JEV_TRACE`.

use super::{is_manifest_signal, is_overrulable, is_quiet, is_static_second_signal};
use antibluff_core::{ExtractedArtifact, Finding, SuspiciousSlice};
use antibluff_llm::jev::{AuditUnit, UnitVerdict};
use std::io::Write;
use std::path::Path;

/// Measurement aid: with `ANTIBLUFF_JEV_TRACE=<file>` every audited package appends one JSON
/// line with Jev's answer per unit, the static findings and the units each is linked to, and
/// the generative auditor's verdict per slice. Nothing reads it back.
pub(super) fn write_trace(
    path: &Path,
    artifact: &ExtractedArtifact,
    rounds: &[(&[AuditUnit], &[UnitVerdict])],
    findings: &[Finding],
    shown_slices: &[SuspiciousSlice],
    llm_verdicts: &[antibluff_llm::SliceVerdictSummary],
    guards: &[&'static str],
) {
    let units: Vec<serde_json::Value> = rounds
        .iter()
        .flat_map(|(units, verdicts)| units.iter().zip(verdicts.iter()))
        .map(|(unit, verdict)| {
            serde_json::json!({
                "id": unit.id,
                "file": unit.file_path,
                "start": unit.start_line,
                "end": unit.end_line,
                "chars": unit.code.len(),
                "swept": unit.swept,
                "truncated": unit.code_truncated,
                "strong_linked": unit.strong_static_linked,
                "parts": verdict.parts,
                "parts_sent": verdict.parts_sent,
                "failed": verdict.failed_requests,
                "broad": verdict.max_broad,
                "behaviour": verdict.max_behaviour,
                "quiet": is_quiet(unit, verdict),
            })
        })
        .collect();
    let findings: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            let slices: Vec<&str> = shown_slices
                .iter()
                .filter(|slice| antibluff_llm::finding_linked_to_slice(finding, slice))
                .map(|slice| slice.id.as_str())
                .collect();
            serde_json::json!({
                "rule": finding.rule_id,
                "title": finding.title,
                "file": finding.file_path,
                "start": finding.start_line,
                "end": finding.end_line,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "overrulable": is_overrulable(finding),
                "hard": antibluff_core::is_hard_invariant(finding),
                "second_signal": is_static_second_signal(finding),
                "manifest_signal": is_manifest_signal(finding),
                "slices": slices,
            })
        })
        .collect();
    let line = serde_json::json!({
        "name": artifact.resolved_name,
        "version": artifact.resolved_version,
        "sha256": artifact.archive_sha256,
        "guards": guards,
        "units": units,
        "findings": findings,
        "llm": llm_verdicts,
    });
    // One write per line: several scans append to the same file.
    let text = format!("{line}\n");
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(mut file) => {
            if let Err(err) = file.write_all(text.as_bytes()) {
                tracing::warn!("failed writing Jev trace to {}: {err}", path.display());
            }
        }
        Err(err) => {
            tracing::warn!("failed opening Jev trace {}: {err}", path.display());
        }
    }
}

pub(super) fn write_trace_if_enabled(
    artifact: &ExtractedArtifact,
    rounds: &[(&[AuditUnit], &[UnitVerdict])],
    findings: &[Finding],
    shown_slices: &[SuspiciousSlice],
    llm_verdicts: &[antibluff_llm::SliceVerdictSummary],
    guards: &[&'static str],
) {
    if let Some(path) = std::env::var_os("ANTIBLUFF_JEV_TRACE").filter(|p| !p.is_empty()) {
        write_trace(
            Path::new(&path),
            artifact,
            rounds,
            findings,
            shown_slices,
            llm_verdicts,
            guards,
        );
    }
}
