//! Post-round2 escalation, corroboration, trace output, and `JevStage` assembly.

use super::context_caps::{apply_model_finding_context_caps, apply_trusted_flag_lowering};
use super::decide_helpers::strongest_doubt;
use super::escalation::{render_jev_signals_for_agent, EscalationInput, EscalationOutput};
use super::reporting::{compute_jev_spend, evaluate_doubt_and_corroboration};
use super::rounds::Round2Result;
use super::trace::write_trace_if_enabled;
use super::{JevPackageOutcome, JevStage};
use crate::agent_stage::AgentAuditRequest;
use crate::ScanPipeline;
use antibluff_core::{ExtractedArtifact, Finding, SuspiciousSlice, TargetSpec, TokenSpend};
use antibluff_llm::jev::{AuditUnit, RoundResult};
use std::collections::HashSet;

/// Decide whether `hybrid` mode should escalate to the multi-turn `AgentAuditor`
/// or gate down to the single-shot `LlmAuditor`.
///
/// Returns `(use_agent, gated_to_llm)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn should_hybrid_escalate_to_agent(
    agent_enabled: bool,
    llm_enabled: bool,
    outcome: JevPackageOutcome,
    trusted_summary: Option<&str>,
    static_blocks: bool,
    max_broad: Option<f64>,
    has_unanswered_units: bool,
    broad_floor: f64,
) -> (bool, bool) {
    if !agent_enabled {
        return (false, false);
    }
    if outcome == JevPackageOutcome::Flagged && trusted_summary.is_some() && !static_blocks {
        return (true, false);
    }
    if outcome != JevPackageOutcome::Escalated {
        return (false, false);
    }
    if broad_floor > 0.0
        && llm_enabled
        && !has_unanswered_units
        && max_broad.is_some_and(|broad| broad < broad_floor)
    {
        return (false, true);
    }
    (true, false)
}

pub(super) struct FinalizeJevInput<'a> {
    pub(super) spec: &'a TargetSpec,
    pub(super) artifact: &'a ExtractedArtifact,
    pub(super) trusted_summary: Option<&'a str>,
    pub(super) prior: &'a [Finding],
    pub(super) all_findings: &'a [Finding],
    pub(super) all_slices: &'a [SuspiciousSlice],
    pub(super) shown_slices: &'a [SuspiciousSlice],
    pub(super) r1_units: &'a [AuditUnit],
    pub(super) r1_guards: &'a [&'static str],
    pub(super) round1: RoundResult,
    pub(super) r2: Round2Result,
    pub(super) round1_undoubted: bool,
    pub(super) static_blocks: bool,
    pub(super) outcome: JevPackageOutcome,
    pub(super) counters: Vec<(&'static str, u64)>,
    pub(super) overruled: Vec<usize>,
    pub(super) unchanged_credentials: Vec<usize>,
    pub(super) standing: Vec<Finding>,
    pub(super) target_label: &'a str,
}

impl ScanPipeline {
    pub(super) async fn finalize_jev_stage(&self, mut input: FinalizeJevInput<'_>) -> JevStage {
        let mut model_asked = input.round1.requests + input.r2.round.requests > 0;
        let answered = [
            (input.r1_units, input.round1.verdicts.as_slice()),
            (
                input.r2.swept.as_slice(),
                input.r2.round.verdicts.as_slice(),
            ),
        ];

        let overall_broad = strongest_doubt(&answered, &HashSet::new()).map(|(broad, _)| broad);
        let has_unanswered_units = input.r2.failed
            || input
                .round1
                .verdicts
                .iter()
                .chain(&input.r2.round.verdicts)
                .any(|verdict| verdict.max_broad.is_none());
        let (hybrid_escalate, hybrid_gated_to_llm) = should_hybrid_escalate_to_agent(
            self.agent_auditor.is_enabled(),
            self.llm_auditor.is_enabled(),
            input.outcome,
            input.trusted_summary,
            input.static_blocks,
            overall_broad,
            has_unanswered_units,
            self.jev_auditor.config().hybrid_agent_broad_floor,
        );
        if hybrid_gated_to_llm {
            input.counters.push(("hybrid_agent_gated_to_llm", 1));
        }

        let mut agent_findings: Vec<Finding> = Vec::new();
        let mut agent_spend: Option<TokenSpend> = None;
        let mut agent_cleared_indexes: Vec<usize> = Vec::new();

        let can_consensus_overrule = self.jev_auditor.config().overrule_static
            && input.round1_undoubted
            && !input.r2.failed
            && super::round_is_undoubted(&input.r2.swept, &input.r2.round);
        let already_blocked_unoverrulable =
            super::decide_helpers::unconditionally_blocked(&input.standing)
                || (super::decide_helpers::blocks(&input.standing) && !can_consensus_overrule);

        let escalation = if hybrid_escalate {
            let jev_signals = render_jev_signals_for_agent(&answered);
            let mut agent_stage = self
                .run_agent_audit_with_context(AgentAuditRequest {
                    spec: input.spec,
                    artifact: input.artifact,
                    trusted_summary: input.trusted_summary,
                    all_findings: input.all_findings,
                    all_slices: input.all_slices,
                    extra_context: Some(&jev_signals),
                })
                .await;
            input.counters.push(("hybrid_agent_escalated", 1));
            input.counters.extend(agent_stage.counters);
            agent_findings.append(&mut agent_stage.findings);
            agent_spend = Some(agent_stage.spend);
            agent_cleared_indexes = agent_stage.cleared_indexes;
            model_asked |= agent_stage.model_asked;
            EscalationOutput::default()
        } else if input.outcome == JevPackageOutcome::Escalated
            && self.llm_auditor.is_enabled()
            && !already_blocked_unoverrulable
        {
            self.run_jev_escalation(
                EscalationInput {
                    spec: input.spec,
                    artifact: input.artifact,
                    trusted_summary: input.trusted_summary,
                    prior: input.prior,
                    all_findings: input.all_findings,
                    all_slices: input.all_slices,
                    shown_slices: input.shown_slices,
                    units: input.r1_units,
                    round1: &input.round1,
                    swept: &input.r2.swept,
                    round2: &input.r2.round,
                    round1_undoubted: input.round1_undoubted,
                    sweep_failed: input.r2.failed,
                },
                &mut input.counters,
                &mut input.overruled,
                &mut input.standing,
            )
            .await
        } else {
            if input.outcome == JevPackageOutcome::Escalated
                && self.llm_auditor.is_enabled()
                && already_blocked_unoverrulable
            {
                input
                    .counters
                    .push(("llm_escalation_skipped_already_blocked", 1));
            }
            EscalationOutput::default()
        };
        model_asked |= escalation.asked;

        let corroboration = if hybrid_escalate {
            None
        } else {
            evaluate_doubt_and_corroboration(
                &answered,
                &input.round1,
                &input.r2.round,
                input.outcome,
                &input.standing,
                &escalation.findings,
                input.trusted_summary,
                self.jev_auditor.config(),
                input.target_label,
                &mut input.counters,
            )
        };

        write_trace_if_enabled(
            input.artifact,
            &answered,
            input.all_findings,
            input.shown_slices,
            &escalation.verdicts,
            input.r1_guards,
        );

        let jev_spend = compute_jev_spend(&input.round1, &input.r2.round);
        let mut findings = input.round1.findings;
        findings.extend(input.r2.round.findings);
        apply_trusted_flag_lowering(&mut findings, input.trusted_summary, &input.standing);
        findings.extend(escalation.findings);
        findings.extend(corroboration);
        apply_model_finding_context_caps(
            &mut findings,
            input.spec.ecosystem,
            input.artifact,
            input.shown_slices,
            &input.r2.swept,
            input.all_findings,
        );
        findings.extend(agent_findings);

        JevStage {
            findings,
            counters: input.counters,
            model_asked,
            jev_spend,
            llm_spend: escalation.llm_spend,
            agent_spend,
            overruled: input.overruled,
            agent_cleared_indexes,
            unchanged_credentials: input.unchanged_credentials,
        }
    }
}
