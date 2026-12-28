//! The generative LLM auditor: config, batch requests, slice verdicts, and the
//! audit outcome.

mod batch;
mod config;
mod transport;
mod url;
mod verdicts;

pub use config::LlmConfig;
pub(crate) use url::{
    extract_json_object, is_loopback, is_sarvam_url, non_empty_env, normalize_chat_completions_url,
    parse_openai_usage,
};
#[cfg(test)]
pub(crate) use verdicts::{verdicts_to_outcome, LlmSliceVerdict};

use crate::slices::rank_slices_for_audit;
use antibluff_core::{
    Confidence, Ecosystem, ExtractedArtifact, Finding, ResultCache, SuspiciousSlice, TokenSpend,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// Per-slice outcome of the semantic audit, including benign verdicts so the engine can
/// downgrade heuristic findings that the auditor judged to be legitimate code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceVerdictSummary {
    pub slice_id: String,
    pub slice_file_path: String,
    pub is_malicious_or_vulnerable: bool,
    pub classification: String,
    pub confidence: Confidence,
}

#[derive(Debug, Default, Clone)]
pub struct LlmAuditOutcome {
    /// Findings for slices the auditor judged malicious or vulnerable
    pub findings: Vec<Finding>,
    /// One entry per audited slice (benign and malicious)
    pub slice_verdicts: Vec<SliceVerdictSummary>,
    /// Whether the audit request completed (false if the LLM was disabled, had no slices, or failed)
    pub completed: bool,
    /// Live API spend across every request this audit sent (replay-cache hits excluded: they
    /// cost nothing). Zero when no request reached the API.
    pub usage: TokenSpend,
    /// Error message when the audit request failed (HTTP status, transport, or JSON parse error).
    /// `None` when `completed` is true or when no request was attempted.
    pub last_error: Option<String>,
}

impl LlmAuditOutcome {
    /// Slices the auditor judged benign with at least the given confidence.
    pub fn benign_slice_ids(&self, min_confidence: Confidence) -> Vec<&str> {
        self.slice_verdicts
            .iter()
            .filter(|v| !v.is_malicious_or_vulnerable && v.confidence >= min_confidence)
            .map(|v| v.slice_id.as_str())
            .collect()
    }
}

pub struct LlmAuditor {
    pub(super) config: LlmConfig,
    pub(super) client: reqwest::Client,
    pub(super) replay: Mutex<ResultCache>,
}

impl LlmAuditor {
    pub fn new(config: LlmConfig) -> Self {
        Self::with_cache_dir(config, &antibluff_core::default_cache_dir())
    }

    /// Keep the replay cache under `cache_dir` instead of the default cache directory.
    pub fn with_cache_dir(config: LlmConfig, cache_dir: &Path) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()
            .unwrap_or_default();
        let replay = ResultCache::open(cache_dir.join("llm-replay.redb"), 256);
        Self {
            config,
            client,
            replay: Mutex::new(replay),
        }
    }

    pub fn set_cache_dir(&self, dir: &Path) {
        let mut guard = self.replay.lock().unwrap_or_else(|e| e.into_inner());
        *guard = ResultCache::open(dir.join("llm-replay.redb"), 256);
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &LlmConfig {
        &self.config
    }

    /// Audit isolated high-risk AST taint slices, de-obfuscated payloads, and Ghidra decompiled
    /// pseudo-C functions in a single batched OpenAI-compatible request (avoiding RPM rate-limits).
    pub async fn audit_slices(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        slices: &[SuspiciousSlice],
    ) -> Vec<Finding> {
        self.audit_slices_with_context(ecosystem, pkg_name, pkg_version, None, &[], slices)
            .await
    }

    /// Audit suspicious slices enriched with the package's inferred project type, expected work,
    /// and any weird structural/compression/password/binary observations discovered in Stages 0–3.
    pub async fn audit_slices_with_context(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        artifact: Option<&ExtractedArtifact>,
        prior_findings: &[Finding],
        slices: &[SuspiciousSlice],
    ) -> Vec<Finding> {
        self.audit_slices_with_trusted_context(
            ecosystem,
            pkg_name,
            pkg_version,
            artifact,
            None,
            prior_findings,
            slices,
        )
        .await
    }

    /// Audit suspicious slices enriched with project context and optional Verified Trusted Provider provenance.
    #[allow(clippy::too_many_arguments)]
    pub async fn audit_slices_with_trusted_context(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        artifact: Option<&ExtractedArtifact>,
        trusted_provider_summary: Option<&str>,
        prior_findings: &[Finding],
        slices: &[SuspiciousSlice],
    ) -> Vec<Finding> {
        self.audit_slices_detailed(
            ecosystem,
            pkg_name,
            pkg_version,
            artifact,
            trusted_provider_summary,
            prior_findings,
            slices,
        )
        .await
        .findings
    }

    /// Full audit outcome: malicious findings plus per-slice verdicts (including benign), so the
    /// engine can downgrade heuristic findings the auditor cleared.
    #[allow(clippy::too_many_arguments)]
    pub async fn audit_slices_detailed(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        artifact: Option<&ExtractedArtifact>,
        trusted_provider_summary: Option<&str>,
        prior_findings: &[Finding],
        slices: &[SuspiciousSlice],
    ) -> LlmAuditOutcome {
        if !self.is_enabled() || slices.is_empty() {
            return LlmAuditOutcome::default();
        }

        let selected = rank_slices_for_audit(slices, prior_findings, self.config.max_slices);
        self.audit_selected_with_cache(
            ecosystem,
            pkg_name,
            pkg_version,
            artifact,
            trusted_provider_summary,
            prior_findings,
            &selected,
            true,
        )
        .await
    }

    /// Full audit outcome bypassing the replay cache (both reads and writes), so live
    /// connection probes always execute a real network round-trip.
    #[allow(clippy::too_many_arguments)]
    pub async fn audit_slices_detailed_live(
        &self,
        ecosystem: Ecosystem,
        pkg_name: &str,
        pkg_version: &str,
        artifact: Option<&ExtractedArtifact>,
        trusted_provider_summary: Option<&str>,
        prior_findings: &[Finding],
        slices: &[SuspiciousSlice],
    ) -> LlmAuditOutcome {
        if !self.is_enabled() || slices.is_empty() {
            return LlmAuditOutcome::default();
        }

        let selected = rank_slices_for_audit(slices, prior_findings, self.config.max_slices);
        self.audit_selected_with_cache(
            ecosystem,
            pkg_name,
            pkg_version,
            artifact,
            trusted_provider_summary,
            prior_findings,
            &selected,
            false,
        )
        .await
    }
}
