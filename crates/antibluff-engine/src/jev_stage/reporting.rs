//! Outcome classification, logging, counter construction, and corroboration wiring for Jev.

use super::corroboration::{
    corroborate, long_standing_files, Doubt, Thresholds, TRUSTED_CORROBORATION_FLOOR,
};
use super::decide_helpers::{blocks, strongest_doubt, SecondSignal};
use super::JevPackageOutcome;
use antibluff_core::{Finding, ThreatCategory};
use antibluff_llm::jev::{AuditUnit, JevConfig, Outcome, RoundResult, UnitVerdict};
use std::collections::HashSet;

pub(super) fn classify_outcome(
    round1_outcome: Outcome,
    round2_outcome: Outcome,
    guards: &[&'static str],
    sweep_failed: bool,
    units: &[AuditUnit],
    swept: &[AuditUnit],
) -> JevPackageOutcome {
    if round1_outcome == Outcome::Malicious || round2_outcome == Outcome::Malicious {
        JevPackageOutcome::Flagged
    } else if round1_outcome == Outcome::Uncertain
        || round2_outcome == Outcome::Uncertain
        || !guards.is_empty()
        || sweep_failed
    {
        JevPackageOutcome::Escalated
    } else if units.is_empty() && swept.is_empty() {
        JevPackageOutcome::NeverAsked
    } else {
        JevPackageOutcome::Cleared
    }
}

pub(super) fn log_round_summary(
    target_label: &str,
    outcome: JevPackageOutcome,
    round1: &RoundResult,
    round2: &RoundResult,
    guards: &[&'static str],
) {
    tracing::info!(
        "Jev audit {}: {:?} (slices: {} flagged, {} undecided, {} cleared; swept files: {} flagged, {} undecided, {} cleared; guards: {:?}; {} request(s), {} failed)",
        target_label,
        outcome,
        round1.count(Outcome::Malicious),
        round1.count(Outcome::Uncertain),
        round1.count(Outcome::Benign),
        round2.count(Outcome::Malicious),
        round2.count(Outcome::Uncertain),
        round2.count(Outcome::Benign),
        guards,
        round1.requests + round2.requests,
        round1.failed_requests + round2.failed_requests,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_round_counters(
    jev_ms: u64,
    outcome: JevPackageOutcome,
    round1: &RoundResult,
    round2: &RoundResult,
    swept_len: usize,
    sweep_left_out: usize,
    sweep_early_stopped: usize,
    guards_len: usize,
    overruled_len: usize,
    unchanged_len: usize,
) -> Vec<(&'static str, u64)> {
    vec![
        ("jev_audit_ms", jev_ms),
        ("jev_outcome_code", outcome as u64),
        ("jev_requests", round1.requests + round2.requests),
        (
            "jev_requests_failed",
            round1.failed_requests + round2.failed_requests,
        ),
        ("jev_cache_hits", round1.cache_hits + round2.cache_hits),
        (
            "jev_input_tokens",
            round1.input_tokens + round2.input_tokens,
        ),
        (
            "jev_output_tokens",
            round1.output_tokens + round2.output_tokens,
        ),
        (
            "jev_slices_flagged",
            round1.count(Outcome::Malicious) as u64,
        ),
        (
            "jev_slices_uncertain",
            round1.count(Outcome::Uncertain) as u64,
        ),
        ("jev_slices_benign", round1.count(Outcome::Benign) as u64),
        ("jev_sweep_files", swept_len as u64),
        (
            "jev_sweep_files_flagged",
            round2.count(Outcome::Malicious) as u64,
        ),
        (
            "jev_sweep_files_uncertain",
            round2.count(Outcome::Uncertain) as u64,
        ),
        ("jev_sweep_files_left_out", sweep_left_out as u64),
        ("jev_sweep_early_stopped", sweep_early_stopped as u64),
        ("jev_guards", guards_len as u64),
        ("jev_static_overruled", overruled_len as u64),
        ("jev_unchanged_credentials_lowered", unchanged_len as u64),
    ]
}

pub(super) fn compute_corroboration(
    outcome: JevPackageOutcome,
    standing: &[Finding],
    escalation_findings: &[Finding],
    doubt: Doubt<'_>,
    trusted_summary: Option<&str>,
    cfg: &JevConfig,
) -> Option<(SecondSignal, Finding)> {
    if outcome != JevPackageOutcome::Escalated || blocks(standing) {
        return None;
    }
    let mut so_far: Vec<Finding> = standing.to_vec();
    so_far.extend(escalation_findings.iter().cloned());
    if blocks(&so_far) {
        return None;
    }
    let standing_prior: Vec<Finding> = standing
        .iter()
        .filter(|f| f.category != ThreatCategory::KnownCve)
        .cloned()
        .collect();
    let static_above = if trusted_summary.is_some() {
        cfg.corroborate_static_above
            .max(TRUSTED_CORROBORATION_FLOOR)
    } else {
        cfg.corroborate_static_above
    };
    let manifest_above = if trusted_summary.is_some() {
        cfg.corroborate_manifest_above
            .max(TRUSTED_CORROBORATION_FLOOR)
    } else {
        cfg.corroborate_manifest_above
    };
    corroborate(
        doubt,
        &standing_prior,
        escalation_findings,
        Thresholds {
            static_above,
            manifest_above,
            llm_above: cfg.corroborate_llm_above,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_doubt_and_corroboration(
    answered: &[(&[AuditUnit], &[UnitVerdict])],
    round1: &RoundResult,
    round2: &RoundResult,
    outcome: JevPackageOutcome,
    standing: &[Finding],
    escalation_findings: &[Finding],
    trusted_summary: Option<&str>,
    cfg: &JevConfig,
    target_label: &str,
    counters: &mut Vec<(&'static str, u64)>,
) -> Option<Finding> {
    let overall = strongest_doubt(answered, &HashSet::new());
    let settled = long_standing_files(standing);
    let doubt = Doubt {
        broad: strongest_doubt(answered, &settled),
        behaviour: round1
            .verdicts
            .iter()
            .chain(&round2.verdicts)
            .filter_map(|verdict| verdict.max_behaviour)
            .fold(0.0_f64, f64::max),
    };
    counters.push((
        "jev_broad_max_pct",
        overall.map_or(0, |(broad, _)| (broad * 100.0).round() as u64),
    ));
    counters.push((
        "jev_behaviour_max_pct",
        (doubt.behaviour * 100.0).round() as u64,
    ));
    let corroboration = compute_corroboration(
        outcome,
        standing,
        escalation_findings,
        doubt,
        trusted_summary,
        cfg,
    );
    counters.push((
        "jev_corroborated",
        corroboration
            .as_ref()
            .map_or(0, |(signal, _)| *signal as u64),
    ));
    if let Some((signal, finding)) = &corroboration {
        tracing::info!(
            "Jev audit {}: doubt corroborated by {:?}: {}",
            target_label,
            signal,
            finding.description
        );
    }
    corroboration.map(|(_, finding)| finding)
}

pub(super) fn compute_jev_spend(
    round1: &RoundResult,
    round2: &RoundResult,
) -> antibluff_core::TokenSpend {
    antibluff_core::TokenSpend {
        requests: round1.requests.saturating_sub(round1.cache_hits)
            + round2.requests.saturating_sub(round2.cache_hits),
        input_tokens: round1.input_tokens + round2.input_tokens,
        output_tokens: round1.output_tokens + round2.output_tokens,
    }
}
