//! Stage 4 execution in `jev` mode: round 1, sweep round 2, overruling, escalation, corroboration.

use super::decide_helpers::{
    apply_overrules, apply_unchanged_credentials, blocks, overruled_findings, round_is_unalarmed,
    round_is_undoubted, unchanged_credential_findings,
};
use super::finalize::FinalizeJevInput;
use super::reporting::{build_round_counters, classify_outcome, log_round_summary};
use super::rounds::{
    filter_read_credentials, prepare_round1, run_sweep_round, should_run_sweep, Round2Result,
};
use super::JevStage;
use crate::ScanPipeline;
use antibluff_core::{ExtractedArtifact, Finding, SuspiciousSlice, TargetSpec, ThreatCategory};
use antibluff_llm::jev::{PackageState, RoundResult};
use std::time::Instant;

impl ScanPipeline {
    pub(crate) async fn run_jev_audit(
        &self,
        spec: &TargetSpec,
        artifact: &ExtractedArtifact,
        trusted_summary: Option<&str>,
        all_findings: &[Finding],
        all_slices: &[SuspiciousSlice],
        target_label: &str,
    ) -> JevStage {
        let started = Instant::now();
        let jev = &self.jev_auditor;
        let prior: Vec<Finding> = all_findings
            .iter()
            .filter(|f| f.category != ThreatCategory::KnownCve)
            .cloned()
            .collect();
        let context = antibluff_llm::build_project_context(
            spec.ecosystem,
            artifact,
            trusted_summary,
            &prior,
            all_slices,
            &jev.config().context,
        );
        let package = PackageState::new(
            &artifact.resolved_name,
            &artifact.resolved_version,
            &context,
        );

        let unconditionally_blocked = super::decide_helpers::unconditionally_blocked(all_findings);
        let effective_max_slices = if unconditionally_blocked {
            jev.config().max_slices.min(1)
        } else {
            jev.config().max_slices
        };

        let mut r1_prep = prepare_round1(
            artifact,
            &prior,
            all_slices,
            effective_max_slices,
            target_label,
        )
        .await;
        if unconditionally_blocked {
            let cap = jev.config().part_chars;
            for unit in &mut r1_prep.units {
                if unit.code.chars().count() > cap {
                    unit.code = unit.code.chars().take(cap).collect();
                    unit.code_truncated = true;
                }
            }
        }
        let round1 = jev.audit_units(&package, &r1_prep.units).await;

        let overrule = jev.config().overrule_static;
        let round1_undoubted = overrule
            && r1_prep.units.len() == r1_prep.shown_slices.len()
            && round_is_undoubted(&r1_prep.units, &round1);
        let mut standing: Vec<Finding> = all_findings.to_vec();
        let mut overruled: Vec<usize> = Vec::new();
        let marked_credentials = if overrule {
            unchanged_credential_findings(all_findings)
        } else {
            Vec::new()
        };
        let round1_unalarmed =
            !marked_credentials.is_empty() && round_is_unalarmed(&r1_prep.units, &round1);
        let mut unchanged_credentials: Vec<usize> = Vec::new();

        let round1_outcome = round1.outcome();
        let budget = jev.config().sweep_budget_chars;
        let max_files = jev.config().sweep_max_files;
        let sweep_wanted = should_run_sweep(
            budget,
            &round1,
            r1_prep.guards.is_empty(),
            round1_undoubted,
            round1_unalarmed,
            &standing,
            &marked_credentials,
        );
        let r2 = if sweep_wanted {
            run_sweep_round(
                jev,
                &package,
                artifact,
                &prior,
                &r1_prep.units,
                budget,
                max_files,
                target_label,
            )
            .await
        } else {
            Round2Result {
                round: RoundResult::default(),
                swept: Vec::new(),
                left_out: 0,
                early_stopped: 0,
                failed: false,
            }
        };

        if round1_undoubted && !r2.failed && round_is_undoubted(&r2.swept, &r2.round) {
            overruled = overruled_findings(
                all_findings,
                &r1_prep.shown_slices,
                &r1_prep.units,
                &round1,
                &r2.swept,
                &r2.round,
            );
            apply_overrules(&mut standing, &overruled);
        }
        if round1_unalarmed && !r2.failed && round_is_unalarmed(&r2.swept, &r2.round) {
            unchanged_credentials = filter_read_credentials(
                &marked_credentials,
                all_findings,
                &r1_prep.shown_slices,
                &r2.swept,
            );
            apply_unchanged_credentials(&mut standing, &unchanged_credentials);
        }
        let static_blocks = blocks(&standing);
        if !overruled.is_empty() {
            tracing::info!(
                "Jev audit {}: {} heuristic finding(s) overruled; static verdict {} blocks",
                target_label,
                overruled.len(),
                if static_blocks { "still" } else { "no longer" }
            );
        }

        let outcome = classify_outcome(
            round1_outcome,
            r2.round.outcome(),
            &r1_prep.guards,
            r2.failed,
            &r1_prep.units,
            &r2.swept,
        );
        let jev_ms = started.elapsed().as_millis() as u64;
        log_round_summary(target_label, outcome, &round1, &r2.round, &r1_prep.guards);
        let counters = build_round_counters(
            jev_ms,
            outcome,
            &round1,
            &r2.round,
            r2.swept.len(),
            r2.left_out,
            r2.early_stopped,
            r1_prep.guards.len(),
            overruled.len(),
            unchanged_credentials.len(),
        );

        self.finalize_jev_stage(FinalizeJevInput {
            spec,
            artifact,
            trusted_summary,
            prior: &prior,
            all_findings,
            all_slices,
            shown_slices: &r1_prep.shown_slices,
            r1_units: &r1_prep.units,
            r1_guards: &r1_prep.guards,
            round1,
            r2,
            round1_undoubted,
            static_blocks,
            outcome,
            counters,
            overruled,
            unchanged_credentials,
            standing,
            target_label,
        })
        .await
    }
}
