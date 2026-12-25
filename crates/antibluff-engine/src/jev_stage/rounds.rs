//! Round 1 input preparation and Round 2 sweep execution for Jev.

use crate::jev_inputs;
use antibluff_core::{ExtractedArtifact, Finding, SuspiciousSlice};
use antibluff_llm::jev::{AuditUnit, JevAuditor, PackageState, RoundResult};

pub(super) struct PreparedRound1 {
    pub(super) shown_slices: Vec<SuspiciousSlice>,
    pub(super) units: Vec<AuditUnit>,
    pub(super) guards: Vec<&'static str>,
}

pub(super) struct Round2Result {
    pub(super) round: RoundResult,
    pub(super) swept: Vec<AuditUnit>,
    pub(super) left_out: usize,
    pub(super) early_stopped: usize,
    pub(super) failed: bool,
}

pub(super) async fn prepare_round1(
    artifact: &ExtractedArtifact,
    prior: &[Finding],
    all_slices: &[SuspiciousSlice],
    max_slices: usize,
    target_label: &str,
) -> PreparedRound1 {
    let selected: Vec<SuspiciousSlice> =
        antibluff_llm::rank_slices_for_audit(all_slices, prior, max_slices)
            .into_iter()
            .cloned()
            .collect();
    let shown_slices = selected.clone();
    let (units, guards) = {
        let artifact = artifact.clone();
        let prior = prior.to_vec();
        tokio::task::spawn_blocking(move || {
            let units: Vec<AuditUnit> = selected
                .iter()
                .map(|slice| jev_inputs::slice_unit(slice, &prior, &artifact))
                .collect();
            (units, jev_inputs::package_guards(&prior, &artifact))
        })
        .await
        .unwrap_or_else(|error| {
            tracing::warn!("Jev audit inputs for {target_label} failed: {error}");
            (Vec::new(), vec!["audit_inputs_unavailable"])
        })
    };
    PreparedRound1 {
        shown_slices,
        units,
        guards,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_sweep_round(
    jev: &JevAuditor,
    package: &PackageState,
    artifact: &ExtractedArtifact,
    prior: &[Finding],
    units: &[AuditUnit],
    budget: usize,
    max_files: usize,
    target_label: &str,
) -> Round2Result {
    let artifact = artifact.clone();
    let prior = prior.to_vec();
    let shown = units.to_vec();
    let mut result = Round2Result {
        round: RoundResult::default(),
        swept: Vec::new(),
        left_out: 0,
        early_stopped: 0,
        failed: false,
    };
    match tokio::task::spawn_blocking(move || {
        jev_inputs::sweep_units_with_limit(&artifact, &shown, &prior, budget, max_files)
    })
    .await
    {
        Ok(sweep) => {
            result.left_out = sweep.left_out;
            result.swept = sweep.units;
        }
        Err(error) => {
            tracing::warn!("Jev sweep for {target_label} failed: {error}");
            result.failed = true;
        }
    }
    if !result.swept.is_empty() {
        let total = result.swept.len();
        let (round, audited) = jev.audit_units_until_flagged(package, &result.swept).await;
        result.round = round;
        if audited < total {
            let skipped = total - audited;
            result.swept.truncate(audited);
            result.early_stopped = skipped;
            result.left_out += skipped;
        }
    }
    result
}

pub(super) fn should_run_sweep(
    budget: usize,
    round1: &RoundResult,
    guards_empty: bool,
    round1_undoubted: bool,
    round1_unalarmed: bool,
    standing: &[Finding],
    marked_credentials: &[usize],
) -> bool {
    if budget == 0 {
        return false;
    }
    let mut tentative = standing.to_vec();
    if round1_unalarmed {
        super::decide_helpers::apply_unchanged_credentials(&mut tentative, marked_credentials);
    }
    tentative.extend_from_slice(&round1.findings);
    let blocks_after_round1 = super::decide_helpers::blocks(&tentative);
    match round1.outcome() {
        // When Round 1 flagged only a manifest slice (`package.json`), the Jev finding is
        // capped to Medium/Medium (`!blocks_after_round1`), so Round 2 must still sweep code.
        antibluff_llm::jev::Outcome::Malicious => !blocks_after_round1,
        antibluff_llm::jev::Outcome::Benign if guards_empty => true,
        _ => round1_undoubted || !blocks_after_round1,
    }
}

pub(super) fn filter_read_credentials(
    marked_credentials: &[usize],
    all_findings: &[Finding],
    shown_slices: &[SuspiciousSlice],
    swept: &[AuditUnit],
) -> Vec<usize> {
    marked_credentials
        .iter()
        .copied()
        .filter(|&index| {
            let Some(finding) = all_findings.get(index) else {
                return false;
            };
            shown_slices
                .iter()
                .any(|slice| antibluff_llm::finding_linked_to_slice(finding, slice))
                || swept
                    .iter()
                    .any(|unit| finding.file_path.as_deref() == Some(unit.file_path.as_str()))
        })
        .collect()
}
