//! Escalation to the generative auditor for packages Jev could not decide.

use super::{apply_overrules, decide_helpers, round_is_undoubted};
use crate::ScanPipeline;
use antibluff_core::{ExtractedArtifact, Finding, SuspiciousSlice, TargetSpec, TokenSpend};
use antibluff_llm::jev::{AuditUnit, Outcome, RoundResult, UnitVerdict};
use std::fmt::Write;
use std::time::Instant;

const MAX_JEV_SIGNAL_ROWS: usize = 20;
const SWEPT_COMPACT_FILE_MAX_BYTES: usize = 16_000;
const SWEPT_HEADER_PREFIX_BYTES: usize = 2_000;

/// Render Jev's per-unit probability scores as a compact attention block for
/// `hybrid` mode's agentic escalation.
pub(super) fn render_jev_signals_for_agent(answered: &[(&[AuditUnit], &[UnitVerdict])]) -> String {
    let mut out = String::from(
        "=== JEV CLASSIFIER SIGNALS (calibrated prior — inspect mid-band files closely) ===\n",
    );
    let mut rows = 0usize;
    for (unit, verdict) in answered
        .iter()
        .flat_map(|(units, verdicts)| units.iter().zip(verdicts.iter()))
        .take(MAX_JEV_SIGNAL_ROWS)
    {
        let broad = verdict
            .max_broad
            .map(|p| format!("{p:.2}"))
            .unwrap_or_else(|| "n/a".to_string());
        let behaviour = verdict
            .max_behaviour
            .map(|p| format!("{p:.2}"))
            .unwrap_or_else(|| "n/a".to_string());
        let _ = writeln!(
            out,
            "- {} (lines {}-{}): outcome={:?}, max_broad={}, max_behaviour={}",
            unit.file_path, unit.start_line, unit.end_line, verdict.outcome, broad, behaviour
        );
        rows += 1;
    }
    if rows == 0 {
        out.push_str("(no Jev units scored)\n");
    }
    out
}

pub(super) struct EscalationInput<'a> {
    pub(super) spec: &'a TargetSpec,
    pub(super) artifact: &'a ExtractedArtifact,
    pub(super) trusted_summary: Option<&'a str>,
    pub(super) prior: &'a [Finding],
    pub(super) all_findings: &'a [Finding],
    pub(super) all_slices: &'a [SuspiciousSlice],
    pub(super) shown_slices: &'a [SuspiciousSlice],
    pub(super) units: &'a [AuditUnit],
    pub(super) round1: &'a RoundResult,
    pub(super) swept: &'a [AuditUnit],
    pub(super) round2: &'a RoundResult,
    pub(super) round1_undoubted: bool,
    pub(super) sweep_failed: bool,
}

#[derive(Default)]
pub(super) struct EscalationOutput {
    pub(super) findings: Vec<Finding>,
    pub(super) verdicts: Vec<antibluff_llm::SliceVerdictSummary>,
    pub(super) llm_spend: Option<TokenSpend>,
    pub(super) asked: bool,
}

impl ScanPipeline {
    /// Run the add-only generative escalation on undecided slices and swept files, updating
    /// `counters`, `overruled`, and `standing` when two-model consensus clears a heuristic.
    pub(super) async fn run_jev_escalation(
        &self,
        input: EscalationInput<'_>,
        counters: &mut Vec<(&'static str, u64)>,
        overruled: &mut Vec<usize>,
        standing: &mut [Finding],
    ) -> EscalationOutput {
        let mut preferred: Vec<String> = input
            .units
            .iter()
            .zip(&input.round1.verdicts)
            .filter(|(_, verdict)| verdict.outcome == Outcome::Uncertain)
            .map(|(unit, _)| unit.id.clone())
            .collect();

        // A swept file has no slice. Hand over the full file when compact (<= 16 KB) so
        // module headers, imports, and permission guards are not sliced off mid-identifier;
        // for larger swept files, prepend the file header before the suspect chunk.
        let mut slices: Vec<SuspiciousSlice> = input.all_slices.to_vec();
        for (unit, verdict) in input.swept.iter().zip(&input.round2.verdicts) {
            if verdict.outcome != Outcome::Uncertain {
                continue;
            }
            let Some(suspect) = verdict.suspect_code.as_deref() else {
                continue;
            };
            let code = if unit.code.len() <= SWEPT_COMPACT_FILE_MAX_BYTES {
                unit.code.clone()
            } else if unit.code.starts_with(suspect) {
                suspect.to_string()
            } else {
                let head_end = unit
                    .code
                    .char_indices()
                    .take_while(|(i, _)| *i < SWEPT_HEADER_PREFIX_BYTES)
                    .last()
                    .map(|(i, c)| i + c.len_utf8())
                    .unwrap_or(0);
                format!(
                    "{}\n// ... [middle omitted] ...\n{}",
                    &unit.code[..head_end],
                    suspect
                )
            };
            preferred.push(unit.id.clone());
            slices.push(SuspiciousSlice {
                id: unit.id.clone(),
                file_path: unit.file_path.clone(),
                language: unit.language.clone(),
                trigger_reason: unit.trigger_reason.clone(),
                sources: unit.sources.clone(),
                sinks: unit.sinks.clone(),
                start_line: unit.start_line,
                end_line: unit.end_line,
                code,
            });
        }

        if slices.is_empty() {
            return EscalationOutput::default();
        }

        let llm_started = Instant::now();
        let audit = self
            .llm_auditor
            .audit_slices_add_only(
                input.spec.ecosystem,
                &input.artifact.resolved_name,
                &input.artifact.resolved_version,
                Some(input.artifact),
                input.trusted_summary,
                input.prior,
                &slices,
                &preferred,
            )
            .await;

        counters.push(("llm_audit_ms", llm_started.elapsed().as_millis() as u64));
        counters.push(("llm_escalation_completed", audit.completed as u64));

        if audit.completed
            && audit.findings.is_empty()
            && self.jev_auditor.config().overrule_static
            && input.round1_undoubted
            && !input.sweep_failed
            && round_is_undoubted(input.swept, input.round2)
        {
            let extra = decide_helpers::consensus_overruled_findings(
                input.all_findings,
                input.shown_slices,
                input.units,
                input.round1,
                &preferred,
            );
            for idx in extra {
                if !overruled.contains(&idx) {
                    overruled.push(idx);
                }
            }
            overruled.sort_unstable();
            apply_overrules(standing, overruled);
            for (k, v) in counters.iter_mut() {
                if *k == "jev_static_overruled" {
                    *v = overruled.len() as u64;
                }
            }
        }

        EscalationOutput {
            findings: audit.findings,
            verdicts: audit.slice_verdicts,
            llm_spend: Some(audit.usage),
            asked: true,
        }
    }
}
