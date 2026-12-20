//! Round execution for [`JevAuditor`]: fan-out requests, single retry pass, and verdict assembly.

use super::decide::{Answers, Decision};
use super::{
    client, decide, questions, AuditUnit, JevAuditor, Outcome, PackageState, RoundResult,
    UnitVerdict,
};
use antibluff_core::Finding;
use std::time::Duration;

/// Findings reported for one round. A package can have many flagged files; the strongest are
/// enough to explain the verdict.
const MAX_FINDINGS_PER_ROUND: usize = 12;

impl JevAuditor {
    /// Ask Jev about every part of every unit and judge the answers.
    pub async fn audit_units(&self, package: &PackageState, units: &[AuditUnit]) -> RoundResult {
        let mut round = RoundResult::default();
        if units.is_empty() {
            return round;
        }
        let model = self.client.config.model.as_str();
        let plans: Vec<(Vec<String>, Vec<usize>)> = units
            .iter()
            .map(|unit| {
                let parts = questions::code_parts(&unit.code);
                let send = questions::parts_to_send(parts.len());
                (parts, send)
            })
            .collect();
        let jobs: Vec<(usize, usize)> = plans
            .iter()
            .enumerate()
            .flat_map(|(unit, (_, send))| send.iter().map(move |part| (unit, *part)))
            .collect();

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
                let parts = questions::code_parts(&unit.code);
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

        let ask_jobs = |jobs: &[(usize, usize)], deadline: tokio::time::Instant| {
            let client = &self.client;
            let plans_ref = &plans;
            let questions_ref = &resolved_questions;
            futures::future::join_all(jobs.iter().map(|&(unit, part)| async move {
                let request = questions::build_request(
                    model,
                    package,
                    &units[unit],
                    &plans_ref[unit].0,
                    part,
                    questions_ref,
                );
                let body = serde_json::to_vec(&request).map_err(|e| format!("client: {e}"))?;
                match tokio::time::timeout_at(deadline, client.ask(body, questions_ref)).await {
                    Ok(result) => result,
                    Err(_) => Err("round timed out".to_string()),
                }
            }))
        };

        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(self.client.config.round_timeout_secs);
        let mut answered = ask_jobs(&jobs, deadline).await;
        let retry_indices: Vec<usize> = answered
            .iter()
            .enumerate()
            .filter(|(_, result)| result.is_err())
            .map(|(idx, _)| idx)
            .collect();
        if !retry_indices.is_empty() {
            let retry_jobs: Vec<(usize, usize)> =
                retry_indices.iter().map(|&idx| jobs[idx]).collect();
            round.requests += retry_jobs.len() as u64;
            let retry_deadline = tokio::time::Instant::now()
                + Duration::from_secs(self.client.config.round_timeout_secs);
            let retried = ask_jobs(&retry_jobs, retry_deadline).await;
            for (retry_idx, result) in retried.into_iter().enumerate() {
                if let Ok(answer) = result {
                    answered[retry_indices[retry_idx]] = Ok(answer);
                }
            }
        }

        let mut per_unit: Vec<Vec<(usize, Result<client::Answered, String>)>> =
            units.iter().map(|_| Vec::new()).collect();
        for ((unit, part), result) in jobs.into_iter().zip(answered) {
            round.requests += 1;
            match &result {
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
            per_unit[unit].push((part, result));
        }

        let mut flagged: Vec<(f64, Finding)> = Vec::new();
        for ((unit, (parts, send)), results) in units.iter().zip(&plans).zip(per_unit) {
            let truncated = unit.code_truncated || send.len() < parts.len();
            let mut outcomes = Vec::with_capacity(results.len());
            let mut failed = 0;
            let mut most_suspect: Option<(f64, usize)> = None;
            let mut max_behaviour: Option<f64> = None;
            let mut strongest: Option<(f64, usize, Decision, Answers)> = None;
            for (part, result) in results {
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
                if most_suspect.is_none_or(|(best, _)| broad > best) {
                    most_suspect = Some((broad, part));
                }
                if decision.outcome == Outcome::Malicious {
                    let strength = decision.strength();
                    if strongest.as_ref().is_none_or(|(best, ..)| strength > *best) {
                        strongest = Some((strength, part, decision, answer.answers));
                    }
                }
            }
            let outcome = Outcome::combine(outcomes);
            if let Some((strength, part, decision, answers)) = &strongest {
                flagged.push((
                    *strength,
                    decide::build_finding(unit, decision, answers, &parts[*part]),
                ));
            }
            round.verdicts.push(UnitVerdict {
                outcome,
                parts: parts.len(),
                parts_sent: send.len(),
                failed_requests: failed,
                max_broad: most_suspect.map(|(broad, _)| broad),
                max_behaviour,
                suspect_code: (outcome != Outcome::Benign).then(|| {
                    let part = most_suspect.map(|(_, part)| part).unwrap_or(send[0]);
                    parts[part].clone()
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
