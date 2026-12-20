//! Stage 4 execution in legacy single-shot `openai` mode.

use super::{emit_llm_progress, SemanticStageInput};
use crate::ScanPipeline;
use antibluff_core::{Confidence, Finding, ModelUsage, ScanUsage, ThreatCategory};
use std::collections::BTreeMap;
use std::time::Instant;

impl ScanPipeline {
    pub(super) async fn run_openai_mode(
        &self,
        input: &SemanticStageInput<'_>,
        all_findings: &mut Vec<Finding>,
        timings: &mut BTreeMap<String, u64>,
        usage: &mut ScanUsage,
    ) {
        let llm_started = Instant::now();
        emit_llm_progress(
            input,
            all_findings.len(),
            format!(
                "Auditing {} suspicious code/binary slices with LLM semantic auditor",
                input.all_slices.len()
            ),
        );
        let behavioral_prior_findings: Vec<Finding> = all_findings
            .iter()
            .filter(|f| f.category != ThreatCategory::KnownCve)
            .cloned()
            .collect();
        let mut outcome = self
            .llm_auditor
            .audit_slices_detailed(
                input.spec.ecosystem,
                &input.artifact.resolved_name,
                &input.artifact.resolved_version,
                Some(input.artifact),
                input.trusted_summary,
                &behavioral_prior_findings,
                input.all_slices,
            )
            .await;

        if outcome.completed {
            let downgraded = antibluff_llm::apply_benign_vetoes(
                all_findings,
                input.all_slices,
                &outcome,
                Confidence::Medium,
            );
            if downgraded > 0 {
                tracing::info!(
                    "LLM auditor cleared {downgraded} heuristic finding(s) as benign for {}",
                    input.target_label
                );
            }
            let lowered =
                antibluff_static::provenance::recheck_behavioural_corroboration(all_findings);
            if lowered > 0 {
                tracing::info!(
                    "Re-graded {lowered} provenance finding(s) to context after the semantic veto for {}",
                    input.target_label
                );
            }
        }

        all_findings.append(&mut outcome.findings);
        timings.insert(
            "llm_audit_ms".to_string(),
            llm_started.elapsed().as_millis() as u64,
        );
        usage.llm = Some(ModelUsage::from_spend(
            self.llm_auditor.config().model.clone(),
            outcome.usage,
        ));
    }
}
