//! Stage 4 in `jev` mode: Jev decides what it can, and the generative auditor adds findings for
//! what Jev could not decide. The generative auditor never downgrades a static finding; Jev
//! overrules only heuristic findings about code it read in full.

use antibluff_core::{
    evidence_class, Confidence, DetectionEngine, EvidenceClass, Finding, RiskVerdict, ScanReport,
    Severity, SuspiciousSlice, ThreatCategory, TokenSpend,
};
use antibluff_llm::jev::decide::{CLEAR, YES};
#[cfg(test)]
use antibluff_llm::jev::Outcome;
use antibluff_llm::jev::{AuditUnit, RoundResult, UnitVerdict};
use std::collections::HashSet;

mod context_caps;
mod corroboration;
mod decide_helpers;
mod escalation;
mod finalize;
mod reporting;
mod rounds;
mod runner;
mod trace;

use corroboration::*;
pub(crate) use decide_helpers::*;

#[cfg(test)]
mod tests;

/// Appended to the description of a finding Jev overruled.
pub(super) const OVERRULED_MARK: &str = " [jev: the code this finding points at was read in full and judged benign; the finding stays in the report but no longer counts as evidence]";

/// Appended to the description of a Jev flag lowered by trusted verification.
pub(super) const TRUSTED_FLAG_LOWERED_MARK: &str = " [jev: the publisher is verified and no static evidence corroborates this flag; capability-dense first-party tooling reads like this at model-precision level. The finding stays in the report but no longer counts as evidence]";

/// Appended to the description of a credential finding lowered as long-standing.
pub(super) const UNCHANGED_CREDENTIAL_LOWERED_MARK: &str = " [jev: an established release already had this finding on the same unchanged file, and the audit stage read the package and is not alarmed by it; the finding stays in the report but no longer counts as evidence]";

/// Appended to the description of a model finding read out of a vendored dependency tree.
pub(super) const VENDORED_TREE_LOWERED_MARK: &str = " [jev: the file is part of a vendored node_modules tree inside the scanned artifact — the dependency is scanned as its own package; without static evidence in the same file this flag no longer counts as evidence]";

/// Appended to the description of a model credential-exfiltration finding whose every
/// network destination is the package's own declared repository/homepage domain.
pub(super) const VENDOR_BOUND_CREDENTIAL_MARK: &str = " [vendor-bound credential flow: every network host in the audited code belongs to the package's own declared repository/homepage domain — the documented vendor-credential-to-vendor-service auth pattern; reported as context]";

/// Jev is not alarmed by a unit whose broad answer is at or below this. Well above the clear
/// cut: it backs a release comparison, it does not stand alone.
pub(super) const UNALARMED: f64 = 0.3;

/// What Jev concluded about the package. The number is what `timings["jev_outcome_code"]`
/// reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JevPackageOutcome {
    /// No slice, no file worth sending, no guard: Jev was not asked.
    NeverAsked = 0,
    /// Everything shown was judged benign and no guard applies.
    Cleared = 1,
    /// Jev could not decide, or a guard forbids clearing.
    Escalated = 2,
    /// Jev judged some code malicious.
    Flagged = 3,
}

pub(crate) struct JevStage {
    /// Findings to add to the report: Jev's, and the generative auditor's for an escalation.
    pub findings: Vec<Finding>,
    /// Entries for `ScanReport.timings`.
    pub counters: Vec<(&'static str, u64)>,
    /// Whether any model was asked about this package.
    pub model_asked: bool,
    /// Live Jev API spend across both rounds (replay-cache hits excluded).
    pub jev_spend: TokenSpend,
    /// Live generative-auditor spend when an escalation was audited, else `None`.
    pub llm_spend: Option<TokenSpend>,
    /// Live agentic-auditor spend when `hybrid` mode escalated to the agent, else `None`.
    pub agent_spend: Option<TokenSpend>,
    /// Indexes, in the findings the stage was given, of the heuristic findings Jev overruled.
    /// The caller lowers them with [`apply_overrules`].
    pub overruled: Vec<usize>,
    /// Indexes cleared by the agentic auditor during a `hybrid` escalation.
    pub agent_cleared_indexes: Vec<usize>,
    /// Indexes of the credential findings an established release already had unchanged, in a
    /// package Jev read and is not alarmed by. The caller lowers them with
    /// [`apply_unchanged_credentials`].
    pub unchanged_credentials: Vec<usize>,
}
