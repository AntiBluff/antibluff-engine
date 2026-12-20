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

pub(super) async fn run_sweep_round(
    jev: &JevAuditor,
    package: &PackageState,
    artifact: &ExtractedArtifact,
    prior: &[Finding],
    units: &[AuditUnit],
    budget: usize,
    target_label: &str,
) -> Round2Result {
    let artifact = artifact.clone();
    let prior = prior.to_vec();
    let shown = units.to_vec();
    let mut result = Round2Result {
        round: RoundResult::default(),
        swept: Vec::new(),
        left_out: 0,
        failed: false,
    };
    match tokio::task::spawn_blocking(move || {
        jev_inputs::sweep_units(&artifact, &shown, &prior, budget)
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
        result.round = jev.audit_units(package, &result.swept).await;
    }
    result
}

pub(super) fn should_run_sweep(
    budget: usize,
    round1_outcome: antibluff_llm::jev::Outcome,
    guards_empty: bool,
    round1_undoubted: bool,
    round1_unalarmed: bool,
    standing: &[Finding],
    marked_credentials: &[usize],
) -> bool {
    if budget == 0 {
        return false;
    }
    let blocks_after_round1 = if round1_unalarmed {
        let mut tentative = standing.to_vec();
        super::decide_helpers::apply_unchanged_credentials(&mut tentative, marked_credentials);
        super::decide_helpers::blocks(&tentative)
    } else {
        super::decide_helpers::blocks(standing)
    };
    match round1_outcome {
        antibluff_llm::jev::Outcome::Malicious => false,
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
