//! The serialized scan report and its query-target coordinates.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: DateTime<Utc>,
    pub target: TargetSpec,
    pub resolved_name: String,
    pub resolved_version: String,
    pub archive_sha256: String,
    pub files_scanned: usize,
    pub risk_score: u32,
    pub verdict: RiskVerdict,
    pub findings: Vec<Finding>,
    pub binaries: Vec<BinaryAnalysisSummary>,
    pub suspicious_slices_analyzed: usize,
    pub llm_auditor_used: bool,
    pub llm_provider: Option<String>,
    /// Detection-engine build that produced this report (`antibluff_engine::ENGINE_VERSION`).
    /// Reports persisted before this field existed deserialize as an empty string, which
    /// consumers must treat as "stale: produced by an unknown older engine".
    #[serde(default)]
    pub engine_version: String,
    /// True when this report was served from a result cache rather than produced by a fresh
    /// pipeline run. Always `false` on reports the engine itself emits; services that cache
    /// reports set it on the copy they hand back.
    #[serde(default)]
    pub cache_hit: bool,
    /// Wall-clock milliseconds for each pipeline stage (`fetch_ms`, `cve_lookup_ms`,
    /// `static_analysis_ms`, `binary_reversing_ms`, `provenance_ms`, `llm_audit_ms`, `total_ms`).
    /// Non-duration counters use an explicit suffix (`static_file_cache_hits`). Empty on reports
    /// written before this field existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub timings: BTreeMap<String, u64>,
    /// Package coordinates the CVE stage queried. A later rescan can ask OSV about this same
    /// set without downloading the artifact again. Empty on reports written before this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve_targets: Vec<CveQueryTarget>,
    /// The trusted-provider identity match (provider name, matched identity, verification
    /// proof) when the artifact's own manifest verifies against the trusted catalogs —
    /// scope + repository org, or package + repo/domain proof. `None` when no verified
    /// publisher matched. Written for observability; the match already gates the Layer-1/
    /// Layer-2 downgrades and feeds the Stage-4 audit context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_provider: Option<TrustedProviderSummary>,
    /// Live model and CPU resources this scan consumed. Token counts exclude replay-cache
    /// hits (they cost nothing); `cpu_ms` covers this process plus the child processes it
    /// waited for. Absent (`None`) on reports written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ScanUsage>,
    /// Findings matched and suppressed by a CI baseline (`--baseline`). Empty unless
    /// baseline diffing suppressed at least one finding in this report.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<SuppressedFinding>,
}

impl ScanReport {
    /// Returns the findings in this report that are not suppressed by a CI baseline.
    #[must_use]
    pub fn active_findings(&self) -> Vec<&Finding> {
        if self.suppressions.is_empty() {
            return self.findings.iter().collect();
        }
        let suppressed: std::collections::HashSet<&str> = self
            .suppressions
            .iter()
            .map(|s| s.fingerprint.as_str())
            .collect();
        self.findings
            .iter()
            .filter(|f| !suppressed.contains(f.fingerprint().as_str()))
            .collect()
    }

    /// Deterministic `(risk_score, verdict)` computed strictly from unsuppressed findings.
    /// When no findings are suppressed, returns `(self.risk_score, self.verdict)` directly.
    #[must_use]
    pub fn effective_score_and_verdict(&self) -> (u32, RiskVerdict) {
        if self.suppressions.is_empty() {
            return (self.risk_score, self.verdict);
        }
        let active: Vec<Finding> = self.active_findings().into_iter().cloned().collect();
        ScanReport::compute_score_and_verdict(&active)
    }
}

/// Live API spend of one auditor across a scan: the requests that were sent to the model's
/// API (replay-cache hits and requests that failed before leaving the client are excluded
/// from the token counts, which only successful responses report) and the token usage those
/// responses carried. A replay-cache hit costs nothing and contributes nothing here.
///
/// Sums combine with `+` (rounds of the same audit, retry passes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSpend {
    /// Requests that were sent to the API, including ones that errored or timed out.
    pub requests: u64,
    /// Prompt/input tokens reported by the API across the answered requests.
    pub input_tokens: u64,
    /// Completion/output tokens reported by the API across the answered requests.
    pub output_tokens: u64,
}

/// Sum of two spends (rounds of the same audit, retry passes, …).
impl std::ops::Add for TokenSpend {
    type Output = TokenSpend;
    fn add(self, other: TokenSpend) -> TokenSpend {
        TokenSpend {
            requests: self.requests + other.requests,
            input_tokens: self.input_tokens + other.input_tokens,
            output_tokens: self.output_tokens + other.output_tokens,
        }
    }
}

impl std::ops::AddAssign for TokenSpend {
    fn add_assign(&mut self, other: TokenSpend) {
        *self = *self + other;
    }
}

/// One model's live spend during a scan, labelled with the model the requests named.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUsage {
    /// Model label the requests named (`sarvam-prism`, `deepseekv4.1-flash-1017`, …).
    pub model: String,
    /// Requests that were sent to the API.
    pub requests: u64,
    /// Prompt/input tokens reported by the API across the answered requests.
    pub input_tokens: u64,
    /// Completion/output tokens reported by the API across the answered requests.
    pub output_tokens: u64,
}

impl ModelUsage {
    /// Label a raw [`TokenSpend`] with the model that produced it.
    pub fn from_spend(model: impl Into<String>, spend: TokenSpend) -> Self {
        Self {
            model: model.into(),
            requests: spend.requests,
            input_tokens: spend.input_tokens,
            output_tokens: spend.output_tokens,
        }
    }
}

/// Resources a scan actually consumed: live model spend plus CPU time. Token counts are the
/// *spend*, not the nominal volume — answers served from the replay caches cost nothing and
/// are excluded, so a scan that hits the caches reports zero tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanUsage {
    /// Jev questioner spend (Stage 4 `jev` mode). `None` when Jev never ran for this scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jev: Option<ModelUsage>,
    /// Generative auditor spend. `None` when it never ran for this scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<ModelUsage>,
    /// Agentic auditor spend (Stage 4 `agent` mode). `None` when it never ran for this
    /// scan — including `agent`-mode scans whose referral gate did not fire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<ModelUsage>,
    /// CPU milliseconds the scan consumed in this process and in child processes it waited
    /// for (Ghidra's headless Java lands here): `RUSAGE_SELF + RUSAGE_CHILDREN` deltas, so
    /// every rayon worker thread is included. Approximated by wall clock on platforms
    /// without rusage.
    #[serde(default)]
    pub cpu_ms: u64,
    /// Wall-clock milliseconds of the scan (`timings.total_ms`, repeated here so the usage
    /// record stands on its own).
    #[serde(default)]
    pub wall_ms: u64,
}

/// Serializable form of the trusted-provider match for [`ScanReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedProviderSummary {
    pub provider_name: String,
    pub matched_identity: String,
    pub verification_proof: String,
}

/// One package version the CVE stage looked up. Stored on [`ScanReport`] so a rescan can
/// repeat the lookup. Mirrors the scanner's query target without a dependency from core
/// back to the CVE crate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CveQueryTarget {
    pub pkg_name: String,
    pub version: String,
    pub osv_ecosystem: String,
    #[serde(default)]
    pub origin_file: Option<String>,
    #[serde(default)]
    pub is_direct: bool,
    #[serde(default)]
    pub cross_ecosystem_probe: bool,
}

/// `ExtractedArtifact.metadata` key the Homebrew fetcher sets to `true` when it took the formula
/// from Homebrew's repository and, if there is a bottle, the bottle from Homebrew's registry
/// with the checksum Homebrew's API publishes.
pub const HOMEBREW_CORE_VERIFIED_KEY: &str = "homebrew_core_verified";
