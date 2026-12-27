//! Round execution for [`JevAuditor`]: fan-out requests, single retry pass, token-limit sub-splitting, and verdict assembly.

use super::decide::{Answers, Decision};
use super::questions::ResolvedQuestion;
use super::{
    client, decide, questions, AuditUnit, JevAuditor, Outcome, PackageState, RoundResult,
    UnitVerdict,
};
use antibluff_core::{Confidence, Finding, Severity};
use std::time::Duration;

/// Findings reported for one round. A package can have many flagged files; the strongest are
/// enough to explain the verdict.
const MAX_FINDINGS_PER_ROUND: usize = 12;
const MAX_TOKEN_SPLIT_DEPTH: usize = 3;
const MIN_TOKEN_SPLIT_CHARS: usize = 300;
const SUBPART_OVERLAP_CHARS: usize = 64;

pub(crate) fn is_token_limit_http_400(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.starts_with("http 400")
        && (lower.contains("tokens; expected")
            || lower.contains("context length")
            || lower.contains("maximum context")
            || lower.contains("prompt is too long")
            || (lower.contains("token") && lower.contains("expected 1")))
}

pub(crate) fn split_code_midpoint(code: &str) -> Option<(String, String)> {
    let chars: Vec<char> = code.chars().collect();
    if chars.len() <= MIN_TOKEN_SPLIT_CHARS {
        return None;
    }
    let lo = chars.len() / 3;
    let hi = (chars.len() * 2) / 3;
    let cut = (lo..hi)
        .rev()
        .find(|&i| chars[i] == '\n')
        .map(|i| i + 1)
        .unwrap_or(chars.len() / 2);
    let overlap = SUBPART_OVERLAP_CHARS.min(cut / 4);
    let right_start = cut.saturating_sub(overlap).max(1);
    if cut == 0 || right_start >= chars.len() {
        return None;
    }
    let left: String = chars[..cut].iter().collect();
    let right: String = chars[right_start..].iter().collect();
    Some((left, right))
}

struct LeafPiece {
    code: String,
    part_note: Option<String>,
    depth: usize,
    result: Result<client::Answered, String>,
}

struct SubPartOutcome {
    pieces: Vec<LeafPiece>,
    extra_requests: u64,
}

#[derive(Clone, Copy)]
struct SplitAskCtx<'a> {
    client: &'a client::JevClient,
    model: &'a str,
    package: &'a PackageState,
    unit: &'a AuditUnit,
    resolved_questions: &'a [ResolvedQuestion],
    deadline: tokio::time::Instant,
}

fn ask_with_token_split<'a>(
    ctx: SplitAskCtx<'a>,
    code: String,
    part_note: Option<String>,
    depth: usize,
) -> futures::future::BoxFuture<'a, SubPartOutcome> {
    Box::pin(async move {
        let request = questions::build_request_for_code(
            ctx.model,
            ctx.package,
            ctx.unit,
            &code,
            part_note.clone(),
            ctx.resolved_questions,
        );
        let body = match serde_json::to_vec(&request) {
            Ok(b) => b,
            Err(e) => {
                return SubPartOutcome {
                    pieces: vec![LeafPiece {
                        code,
                        part_note,
                        depth,
                        result: Err(format!("client: {e}")),
                    }],
                    extra_requests: 0,
                };
            }
        };
        let result = match tokio::time::timeout_at(
            ctx.deadline,
            ctx.client.ask(body, ctx.resolved_questions),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err("round timed out".to_string()),
        };

        if let Err(ref err) = result {
            if depth < MAX_TOKEN_SPLIT_DEPTH && is_token_limit_http_400(err) {
                if let Some((left, right)) = split_code_midpoint(&code) {
                    let base_note = part_note
                        .unwrap_or_else(|| "part 1 of 1; split to fit context window".to_string());
                    let left_note = Some(format!("{base_note} (sub-part 1 of 2)"));
                    let right_note = Some(format!("{base_note} (sub-part 2 of 2)"));
                    let (lhs, rhs) = futures::future::join(
                        ask_with_token_split(ctx, left, left_note, depth + 1),
                        ask_with_token_split(ctx, right, right_note, depth + 1),
                    )
                    .await;
                    let mut pieces = lhs.pieces;
                    pieces.extend(rhs.pieces);
                    return SubPartOutcome {
                        pieces,
                        // 2 child requests sent after 1 oversized parent probe
                        extra_requests: 2 + lhs.extra_requests + rhs.extra_requests,
                    };
                }
            }
        }

        SubPartOutcome {
            pieces: vec![LeafPiece {
                code,
                part_note,
                depth,
                result,
            }],
            extra_requests: 0,
        }
    })
}

impl JevAuditor {
    /// Ask Jev about every part of every unit and judge the answers.
    pub async fn audit_units(&self, package: &PackageState, units: &[AuditUnit]) -> RoundResult {
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(self.client.config.round_timeout_secs);
        self.audit_units_with_deadline(package, units, deadline)
            .await
    }

    /// Ask Jev about `units` in concurrency-sized waves under one shared round deadline,
    /// stopping early once a wave confirms a blocking malicious finding (`severity >= High`
    /// and `confidence >= Medium`) or once the round deadline expires.
    ///
    /// Returns `(round_result, audited_units_count)` where `round_result.verdicts.len() ==
    /// audited_units_count`.
    pub async fn audit_units_until_flagged(
        &self,
        package: &PackageState,
        units: &[AuditUnit],
    ) -> (RoundResult, usize) {
        if units.is_empty() {
            return (RoundResult::default(), 0);
        }
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(self.client.config.round_timeout_secs);
        let wave_size = self.client.config.concurrency.max(1);
        if units.len() <= wave_size {
            let round = self
                .audit_units_with_deadline(package, units, deadline)
                .await;
            return (round, units.len());
        }

        let mut merged = RoundResult::default();
        let mut audited = 0usize;
        for wave in units.chunks(wave_size) {
            if audited > 0 && tokio::time::Instant::now() >= deadline {
                break;
            }
            let wave_round = self
                .audit_units_with_deadline(package, wave, deadline)
                .await;
            let wave_blocks = wave_round
                .findings
                .iter()
                .any(|f| f.severity >= Severity::High && f.confidence >= Confidence::Medium);
            merged.requests += wave_round.requests;
            merged.failed_requests += wave_round.failed_requests;
            merged.cache_hits += wave_round.cache_hits;
            merged.input_tokens += wave_round.input_tokens;
            merged.output_tokens += wave_round.output_tokens;
            if merged.first_error.is_none() {
                merged.first_error = wave_round.first_error;
            }
            merged.verdicts.extend(wave_round.verdicts);
            merged.findings.extend(wave_round.findings);
            audited += wave.len();
            if wave_blocks {
                break;
            }
        }
        merged.findings.truncate(MAX_FINDINGS_PER_ROUND);
        (merged, audited)
    }

    async fn audit_units_with_deadline(
        &self,
        package: &PackageState,
        units: &[AuditUnit],
        deadline: tokio::time::Instant,
    ) -> RoundResult {
        let mut round = RoundResult::default();
        if units.is_empty() {
            return round;
        }
        let model = self.client.config.model.as_str();
        let part_limit = self.client.config.part_chars;
        let max_prompt_tokens = self.client.config.max_prompt_tokens;
        let max_parts = self.client.config.max_parts;
        let resolved_questions = questions::resolve_questions(
            &self.client.config.question_overrides,
            &self.client.config.question_arrangement,
        );
        if resolved_questions.is_empty() {
            round.first_error = Some(
                "the Jev question set is empty: every question is disabled or removed, \
                 so nothing can be judged"
                    .to_string(),
            );
            for unit in units {
                let parts = questions::code_parts_with_limit(&unit.code, part_limit);
                round.requests += 1;
                round.failed_requests += 1;
                round.verdicts.push(UnitVerdict {
                    outcome: Outcome::Uncertain,
                    parts: parts.len(),
                    parts_sent: 0,
                    failed_requests: 1,
                    max_broad: None,
                    max_behaviour: None,
                    suspect_code: parts.first().cloned(),
                });
            }
            return round;
        }

        let plans: Vec<(Vec<String>, Vec<usize>)> = units
            .iter()
            .map(|unit| {
                let token_budget = (max_prompt_tokens > 0).then(|| {
                    let overhead = questions::estimate_request_overhead_tokens(
                        package,
                        unit,
                        &resolved_questions,
                    );
                    max_prompt_tokens.saturating_sub(overhead).max(128)
                });
                let parts =
                    questions::code_parts_with_token_budget(&unit.code, part_limit, token_budget);
                let send = questions::parts_to_send_with_limit(parts.len(), max_parts);
                (parts, send)
            })
            .collect();
        let jobs: Vec<(usize, usize)> = plans
            .iter()
            .enumerate()
            .flat_map(|(unit, (_, send))| send.iter().map(move |part| (unit, *part)))
            .collect();

        let ask_jobs = |jobs: &[(usize, usize)], deadline: tokio::time::Instant| {
            let client = &self.client;
            let plans_ref = &plans;
            let questions_ref = &resolved_questions;
            futures::future::join_all(jobs.iter().map(|&(unit, part)| async move {
                let parts_slice = &plans_ref[unit].0;
                let note = (parts_slice.len() > 1).then(|| {
                    format!(
                        "part {} of {}; the other parts are judged separately",
                        part + 1,
                        parts_slice.len()
                    )
                });
                let ctx = SplitAskCtx {
                    client,
                    model,
                    package,
                    unit: &units[unit],
                    resolved_questions: questions_ref,
                    deadline,
                };
                ask_with_token_split(ctx, parts_slice[part].clone(), note, 0).await
            }))
        };

        let mut answered = ask_jobs(&jobs, deadline).await;
        let failed_leaves: Vec<(usize, usize)> = answered
            .iter()
            .enumerate()
            .flat_map(|(job_idx, outcome)| {
                outcome
                    .pieces
                    .iter()
                    .enumerate()
                    .filter(|(_, leaf)| leaf.result.is_err())
                    .map(move |(piece_idx, _)| (job_idx, piece_idx))
            })
            .collect();
        if !failed_leaves.is_empty() && tokio::time::Instant::now() < deadline {
            let retried =
                futures::future::join_all(failed_leaves.iter().map(|&(job_idx, piece_idx)| {
                    let (unit_idx, _part) = jobs[job_idx];
                    let leaf = &answered[job_idx].pieces[piece_idx];
                    let ctx = SplitAskCtx {
                        client: &self.client,
                        model,
                        package,
                        unit: &units[unit_idx],
                        resolved_questions: &resolved_questions,
                        deadline,
                    };
                    ask_with_token_split(ctx, leaf.code.clone(), leaf.part_note.clone(), leaf.depth)
                }))
                .await;
            for ((job_idx, piece_idx), outcome) in failed_leaves.into_iter().zip(retried).rev() {
                round.requests += 1 + outcome.extra_requests;
                if outcome.pieces.len() > 1 || outcome.pieces.iter().any(|p| p.result.is_ok()) {
                    answered[job_idx]
                        .pieces
                        .splice(piece_idx..=piece_idx, outcome.pieces);
                }
            }
        }

        let mut per_unit: Vec<Vec<(String, Result<client::Answered, String>)>> =
            units.iter().map(|_| Vec::new()).collect();
        for ((unit, _part), outcome) in jobs.into_iter().zip(answered) {
            round.requests += 1 + outcome.extra_requests;
            for leaf in outcome.pieces {
                match &leaf.result {
                    Ok(answer) => {
                        round.cache_hits += answer.from_cache as u64;
                        if !answer.from_cache {
                            round.input_tokens += answer.input_tokens;
                            round.output_tokens += answer.output_tokens;
                        }
                    }
                    Err(error) => {
                        round.failed_requests += 1;
                        round.first_error.get_or_insert_with(|| error.clone());
                    }
                }
                per_unit[unit].push((leaf.code, leaf.result));
            }
        }

        let mut flagged: Vec<(f64, Finding)> = Vec::new();
        for ((unit, (parts, send)), results) in units.iter().zip(&plans).zip(per_unit) {
            let truncated = unit.code_truncated || send.len() < parts.len();
            let mut outcomes = Vec::with_capacity(results.len());
            let mut failed = 0;
            let mut most_suspect: Option<(f64, String)> = None;
            let mut max_behaviour: Option<f64> = None;
            let mut strongest: Option<(f64, String, Decision, Answers)> = None;
            for (piece_code, result) in results {
                let Ok(answer) = result else {
                    failed += 1;
                    outcomes.push(Outcome::Uncertain);
                    continue;
                };
                let decision =
                    decide::decide(&answer.answers, unit.strong_static_linked, truncated);
                outcomes.push(decision.outcome);
                let broad = decision.broad_p;
                if max_behaviour.is_none_or(|best| decision.top_p > best) {
                    max_behaviour = Some(decision.top_p);
                }
                if most_suspect.as_ref().is_none_or(|(best, _)| broad > *best) {
                    most_suspect = Some((broad, piece_code.clone()));
                }
                if decision.outcome == Outcome::Malicious {
                    let strength = decision.strength();
                    if strongest.as_ref().is_none_or(|(best, ..)| strength > *best) {
                        strongest = Some((strength, piece_code, decision, answer.answers));
                    }
                }
            }
            let outcome = Outcome::combine(outcomes);
            if let Some((strength, piece_code, decision, answers)) = &strongest {
                flagged.push((
                    *strength,
                    decide::build_finding(unit, decision, answers, piece_code),
                ));
            }
            round.verdicts.push(UnitVerdict {
                outcome,
                parts: parts.len(),
                parts_sent: send.len(),
                failed_requests: failed,
                max_broad: most_suspect.as_ref().map(|(broad, _)| *broad),
                max_behaviour,
                suspect_code: (outcome != Outcome::Benign).then(|| {
                    most_suspect
                        .map(|(_, code)| code)
                        .unwrap_or_else(|| parts[send[0]].clone())
                }),
            });
        }
        flagged.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        round.findings = flagged
            .into_iter()
            .take(MAX_FINDINGS_PER_ROUND)
            .map(|(_, finding)| finding)
            .collect();

        if let Some(error) = &round.first_error {
            tracing::warn!(
                "Jev: {} of {} request(s) failed for {}@{}; the affected code is left undecided. First error: {}",
                round.failed_requests,
                round.requests,
                package.name,
                package.version,
                error
            );
        }
        round
    }
}
