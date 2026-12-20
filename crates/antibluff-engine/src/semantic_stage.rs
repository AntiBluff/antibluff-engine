//! Stage 4: semantic audit dispatch (`agent`, `jev`, or `openai` mode).

mod openai;

use crate::agent_stage::AgentAuditRequest;
use crate::pipeline_helpers::emit_progress;
use crate::{agent_stage, jev_stage, ScanPipeline};
use antibluff_core::{
    ExtractedArtifact, Finding, ModelUsage, ScanOptions, ScanProgressCallback, ScanStage,
    ScanUsage, SuspiciousSlice, TargetSpec, ThreatCategory,
};
use std::collections::BTreeMap;

pub(crate) struct SemanticStageInput<'a> {
    pub(crate) spec: &'a TargetSpec,
    pub(crate) artifact: &'a ExtractedArtifact,
    pub(crate) options: &'a ScanOptions,
    pub(crate) trusted_summary: Option<&'a str>,
    pub(crate) all_slices: &'a [SuspiciousSlice],
    pub(crate) target_label: &'a str,
    pub(crate) on_progress: Option<&'a ScanProgressCallback>,
}

fn emit_llm_progress(input: &SemanticStageInput<'_>, findings_count: usize, message: String) {
    emit_progress(
        input.on_progress,
        ScanStage::LlmAudit,
        92,
        message,
        Some(input.target_label.to_string()),
        findings_count,
    );
}

impl ScanPipeline {
    /// Run Stage 4 in whichever mode is active (`agent`, `jev`, or `openai`) and return
    /// whether a model was asked about the package.
    pub(crate) async fn run_semantic_stage(
        &self,
        input: SemanticStageInput<'_>,
        all_findings: &mut Vec<Finding>,
        timings: &mut BTreeMap<String, u64>,
        usage: &mut ScanUsage,
    ) -> bool {
        let hybrid_mode = input.options.enable_llm
            && self.jev_auditor.is_enabled()
            && self.agent_auditor.is_enabled();
        let agent_mode =
            !hybrid_mode && input.options.enable_llm && self.agent_auditor.is_enabled();
        let jev_mode = !hybrid_mode
            && !agent_mode
            && input.options.enable_llm
            && self.jev_auditor.is_enabled();
        let openai_mode = !hybrid_mode
            && !jev_mode
            && !agent_mode
            && input.options.enable_llm
            && self.llm_auditor.is_enabled()
            && !input.all_slices.is_empty();

        if hybrid_mode || jev_mode {
            return self
                .run_jev_mode(&input, all_findings, timings, usage)
                .await;
        }
        if agent_mode {
            return self
                .run_agent_mode(&input, all_findings, timings, usage)
                .await;
        }
        if openai_mode {
            self.run_openai_mode(&input, all_findings, timings, usage)
                .await;
            return true;
        }
        false
    }

    async fn run_agent_mode(
        &self,
        input: &SemanticStageInput<'_>,
        all_findings: &mut Vec<Finding>,
        timings: &mut BTreeMap<String, u64>,
        usage: &mut ScanUsage,
    ) -> bool {
        // Offload referral evaluation (which scans disk files for zero-finding capability
        // combos / purpose mismatches) onto the blocking pool.
        let ecosystem = input.spec.ecosystem;
        let artifact_clone = input.artifact.clone();
        let trusted_owned = input.trusted_summary.map(str::to_string);
        let findings_clone = all_findings.clone();
        let decision = tokio::task::spawn_blocking(move || {
            agent_stage::evaluate_agent_referral(
                ecosystem,
                &artifact_clone,
                trusted_owned.as_deref(),
                &findings_clone,
            )
        })
        .await
        .unwrap_or_else(|err| {
            tracing::warn!(error = %err, "agent referral task panicked; falling back inline");
            agent_stage::evaluate_agent_referral(
                input.spec.ecosystem,
                input.artifact,
                input.trusted_summary,
                all_findings,
            )
        });

        if !decision.referred {
            timings.insert("agent_referral".to_string(), 0);
            return false;
        }
        let extra_context = decision.render_extra_context();
        let non_cve_count = all_findings
            .iter()
            .filter(|f| f.category != ThreatCategory::KnownCve)
            .count();
        let reason_label = if decision.by_static_findings {
            format!("{non_cve_count} static finding(s)")
        } else {
            format!("{} capability/mismatch pointer(s)", decision.pointers.len())
        };
        emit_llm_progress(
            input,
            all_findings.len(),
            format!(
                "Deep-auditing {} ({reason_label}) with the agentic LLM auditor",
                input.target_label
            ),
        );
        let mut stage = self
            .run_agent_audit_with_context(AgentAuditRequest {
                spec: input.spec,
                artifact: input.artifact,
                trusted_summary: input.trusted_summary,
                all_findings,
                all_slices: input.all_slices,
                extra_context: extra_context.as_deref(),
            })
            .await;
        let cleared = agent_stage::apply_agent_clear(all_findings, &stage.cleared_indexes);
        if cleared > 0 {
            tracing::info!(
                "agentic auditor cleared {cleared} heuristic finding(s) for {}",
                input.target_label
            );
        }
        all_findings.append(&mut stage.findings);
        for (name, value) in stage.counters {
            timings.insert(name.to_string(), value);
        }
        timings.insert("agent_referral".to_string(), 1);
        if decision.by_capability_or_mismatch {
            timings.insert("agent_capability_referral".to_string(), 1);
        }
        usage.agent = Some(ModelUsage::from_spend(
            self.agent_auditor.config().model.clone(),
            stage.spend,
        ));
        stage.model_asked
    }

    async fn run_jev_mode(
        &self,
        input: &SemanticStageInput<'_>,
        all_findings: &mut Vec<Finding>,
        timings: &mut BTreeMap<String, u64>,
        usage: &mut ScanUsage,
    ) -> bool {
        emit_llm_progress(
            input,
            all_findings.len(),
            format!(
                "Auditing {} suspicious code/binary slices with the Jev auditor",
                input.all_slices.len()
            ),
        );
        let mut stage = self
            .run_jev_audit(
                input.spec,
                input.artifact,
                input.trusted_summary,
                all_findings,
                input.all_slices,
                input.target_label,
            )
            .await;
        jev_stage::apply_overrules(all_findings, &stage.overruled);
        jev_stage::apply_unchanged_credentials(all_findings, &stage.unchanged_credentials);
        if !stage.agent_cleared_indexes.is_empty() {
            agent_stage::apply_agent_clear(all_findings, &stage.agent_cleared_indexes);
        }
        all_findings.append(&mut stage.findings);
        for (name, value) in stage.counters {
            timings.insert(name.to_string(), value);
        }
        usage.jev = Some(ModelUsage::from_spend(
            self.jev_auditor.config().model.clone(),
            stage.jev_spend,
        ));
        usage.llm = stage
            .llm_spend
            .map(|spend| ModelUsage::from_spend(self.llm_auditor.config().model.clone(), spend));
        usage.agent = stage
            .agent_spend
            .map(|spend| ModelUsage::from_spend(self.agent_auditor.config().model.clone(), spend));
        stage.model_asked
    }
}
