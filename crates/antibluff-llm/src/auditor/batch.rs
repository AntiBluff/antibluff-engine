//! Slice selection and retry orchestration for [`LlmAuditor`].

use super::{LlmAuditOutcome, LlmAuditor};
use crate::prompts::non_blank;
use crate::slices::{build_project_context, rank_slices_for_audit};
use antibluff_core::{Ecosystem, ExtractedArtifact, Finding, SuspiciousSlice, TokenSpend};
use std::time::Duration;

/// How often an add-only audit is sent before it is given up as not completed.
const ADD_ONLY_ATTEMPTS: u32 = 3;

impl LlmAuditor {
    /// Audit a package another auditor could not decide, to add findings only.
    #[allow(clippy::too_many_arguments)]
    pub async fn audit_slices_add_only(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        artifact: Option<&ExtractedArtifact>,
        trusted_provider_summary: Option<&str>,
        prior_findings: &[Finding],
        slices: &[SuspiciousSlice],
        preferred_slice_ids: &[String],
    ) -> LlmAuditOutcome {
        if !self.is_enabled() || slices.is_empty() {
            return LlmAuditOutcome::default();
        }
        let ranked = rank_slices_for_audit(slices, prior_findings, slices.len());
        let (preferred, rest): (Vec<&SuspiciousSlice>, Vec<&SuspiciousSlice>) = ranked
            .into_iter()
            .partition(|s| preferred_slice_ids.contains(&s.id));
        let selected: Vec<&SuspiciousSlice> = preferred
            .into_iter()
            .chain(rest)
            .take(self.config.max_slices)
            .collect();
        let mut outcome = LlmAuditOutcome::default();
        let mut spent = TokenSpend::default();
        for attempt in 0..ADD_ONLY_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(2 * attempt as u64)).await;
            }
            outcome = self
                .audit_selected_with_cache(
                    ecosystem,
                    pkg_name,
                    pkg_version,
                    artifact,
                    trusted_provider_summary,
                    prior_findings,
                    &selected,
                    true,
                )
                .await;
            spent += outcome.usage;
            if outcome.completed {
                break;
            }
        }
        outcome.slice_verdicts.clear();
        outcome.usage = spent;
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn audit_selected_with_cache(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        artifact: Option<&ExtractedArtifact>,
        trusted_provider_summary: Option<&str>,
        prior_findings: &[Finding],
        selected: &[&SuspiciousSlice],
        use_replay_cache: bool,
    ) -> LlmAuditOutcome {
        if selected.is_empty() {
            return LlmAuditOutcome::default();
        }
        let context_summary = artifact
            .map(|art| {
                let owned: Vec<SuspiciousSlice> = selected.iter().copied().cloned().collect();
                build_project_context(
                    ecosystem,
                    art,
                    trusted_provider_summary,
                    prior_findings,
                    &owned,
                    &self.config.prompts.context,
                )
                .to_prompt_text(non_blank(
                    self.config.prompts.context_block_template.as_ref(),
                ))
            })
            .unwrap_or_default();

        match self
            .audit_batch_with_cache(
                ecosystem,
                pkg_name,
                pkg_version,
                &context_summary,
                selected,
                use_replay_cache,
            )
            .await
        {
            Ok(mut outcome) => {
                outcome.completed = true;
                outcome.last_error = None;
                outcome
            }
            Err(e) => {
                let err_msg = format!("{e:#}");
                tracing::warn!("LLM semantic batch audit failed: {}", err_msg);
                LlmAuditOutcome {
                    last_error: Some(err_msg),
                    ..LlmAuditOutcome::default()
                }
            }
        }
    }
}
