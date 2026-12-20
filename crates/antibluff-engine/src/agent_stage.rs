//! Stage 4 in `agent` mode: a max-recall referral gate hands every package with even
//! one non-CVE rule firing to the agentic auditor. See `docs/06-agent-auditor.md`.

mod analysis_tools;
mod binary_tools;
mod bundle_tools;
mod clearing;
mod context;
mod file_tools;
mod grounding;
mod intel_tools;
mod ioc_tools;
mod referral;
mod search_tools;
mod tool_defs;
mod toolset;
mod verdict;

#[cfg(test)]
mod tests;

pub(crate) use clearing::apply_agent_clear;
pub(crate) use referral::evaluate_agent_referral;

use crate::ScanPipeline;
use antibluff_core::{ExtractedArtifact, Finding, SuspiciousSlice, TargetSpec, TokenSpend};
use antibluff_llm::{AgentContext, AgentVerdict};
use clearing::clearable_heuristic_indexes_for_artifact;
use context::render_referral_summary;
use std::sync::Arc;
use std::time::Instant;
use toolset::{ArtifactToolset, ArtifactToolsetParams};
use verdict::{apply_agent_context_caps, corroborate_uncertain_verdict, incomplete_marker};

/// Inputs for running the Stage-4 agentic auditor on a single package.
pub(crate) struct AgentAuditRequest<'a> {
    pub(crate) spec: &'a TargetSpec,
    pub(crate) artifact: &'a ExtractedArtifact,
    pub(crate) trusted_summary: Option<&'a str>,
    pub(crate) all_findings: &'a [Finding],
    pub(crate) all_slices: &'a [SuspiciousSlice],
    pub(crate) extra_context: Option<&'a str>,
}

/// What the agentic audit produced for one package, in the shape the pipeline folds
/// into `all_findings`, `timings`, and `usage`.
pub(crate) struct AgentStage {
    /// Findings to append: `AGENT-AUDIT-*` convictions plus the non-scoring
    /// `AGENT-AUDIT-INCOMPLETE-001` marker when the loop did not conclude.
    pub(crate) findings: Vec<Finding>,
    pub(crate) counters: Vec<(&'static str, u64)>,
    /// Indexes into the caller's findings that the benign verdict lowers.
    pub(crate) cleared_indexes: Vec<usize>,
    /// Whether the agentic auditor was used at all (always true when the stage ran).
    pub(crate) model_asked: bool,
    pub(crate) spend: TokenSpend,
}

impl ScanPipeline {
    /// Run the agentic audit with an optional extra context block (used by
    /// capability/mismatch referrals and `hybrid` mode's Jev probability scores).
    pub(crate) async fn run_agent_audit_with_context(
        &self,
        req: AgentAuditRequest<'_>,
    ) -> AgentStage {
        let started = Instant::now();
        let skills = self.agent_auditor.config().skills.clone();
        let mut referral_summary =
            render_referral_summary(req.artifact, req.all_findings, req.all_slices, &skills);
        if let Some(extra) = req.extra_context.filter(|s| !s.trim().is_empty()) {
            referral_summary.push('\n');
            referral_summary.push_str(extra);
        }
        let context = AgentContext {
            package_name: req.artifact.resolved_name.clone(),
            package_version: req.artifact.resolved_version.clone(),
            ecosystem: req.spec.ecosystem.to_string(),
            trusted_provider: req.trusted_summary.map(str::to_string),
            referral_summary,
            has_hard_invariant: req
                .all_findings
                .iter()
                .any(antibluff_core::is_hard_invariant),
        };
        let toolset = Arc::new(ArtifactToolset::new(ArtifactToolsetParams {
            ecosystem: req.spec.ecosystem,
            artifact: req.artifact.clone(),
            static_findings: req.all_findings.to_vec(),
            suspicious_slices: req.all_slices.to_vec(),
            static_analyzer: self.static_analyzer.clone(),
            cache_dir: self.fetcher.config().cache_dir.clone(),
            ghidra_env: self.binary_analyzer.ghidra_environment().cloned(),
            binary_config: self.binary_analyzer_config.clone(),
            skills,
        }));
        let outcome = self.agent_auditor.audit_package(toolset, &context).await;

        // Model findings enter through the same context caps the Jev findings pass.
        let mut findings = outcome.findings;
        apply_agent_context_caps(
            &mut findings,
            req.spec.ecosystem,
            req.artifact,
            req.all_findings,
        );

        let mut counters: Vec<(&'static str, u64)> = vec![
            ("agent_rounds", outcome.rounds as u64),
            ("agent_tool_calls", outcome.tool_calls as u64),
            ("agent_input_tokens", outcome.usage.input_tokens),
            ("agent_output_tokens", outcome.usage.output_tokens),
            (
                "agent_files_investigated",
                outcome.investigated_files.len() as u64,
            ),
            (
                "agent_findings_disproved",
                outcome.findings_disproved as u64,
            ),
        ];
        let mut cleared_indexes: Vec<usize> = Vec::new();
        match outcome.verdict {
            Some(AgentVerdict::Flagged) => {
                counters.push(("agent_outcome_code", 3));
            }
            Some(AgentVerdict::Cleared) => {
                counters.push(("agent_outcome_code", 1));
                cleared_indexes =
                    clearable_heuristic_indexes_for_artifact(req.all_findings, Some(req.artifact));
            }
            Some(AgentVerdict::Uncertain) => {
                counters.push(("agent_outcome_code", 2));
                if let Some(corr) = corroborate_uncertain_verdict(
                    req.all_findings,
                    req.trusted_summary,
                    &outcome.summary,
                ) {
                    findings.push(corr);
                }
                findings.push(incomplete_marker(&outcome.summary));
            }
            // Loop never concluded (API failure / timeout / budget): static findings stand.
            None => {
                counters.push(("agent_outcome_code", 2));
                findings.push(incomplete_marker(&outcome.summary));
            }
        }
        counters.push(("agent_audit_ms", started.elapsed().as_millis() as u64));

        AgentStage {
            findings,
            counters,
            cleared_indexes,
            model_asked: true,
            spend: outcome.usage,
        }
    }
}
