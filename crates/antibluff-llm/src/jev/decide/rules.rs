//! Decision rule turning Jev probabilities into a [`Decision`].

use super::types::{
    Answers, Decision, Outcome, Signal, CLEAR, FLAG_FLOOR, MALICIOUS_SIGNALS, UNCLASSIFIED, YES,
};
use antibluff_core::{Confidence, Severity};

/// Verdict for one part of a slice or file.
///
/// - malicious: the broad question is a clear yes, or a behaviour question is a clear yes and
///   the broad question is above `FLAG_FLOOR`.
/// - benign: the broad question is at or below `CLEAR`, no behaviour question is a clear yes,
///   no HIGH or CRITICAL static finding is linked to the code, and none of its file is unseen.
/// - uncertain: everything else.
pub fn decide(answers: &Answers, strong_static_linked: bool, code_truncated: bool) -> Decision {
    // Highest probability first; equal probabilities in descending id order.
    let mut ranked: Vec<(f64, &Signal)> = MALICIOUS_SIGNALS
        .iter()
        .map(|signal| (answers.get(signal.id), signal))
        .collect();
    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.id.cmp(a.1.id))
    });
    let (top_p, top) = ranked[0];
    let fired: Vec<&'static str> = ranked
        .iter()
        .filter(|(p, _)| *p >= YES)
        .map(|(_, signal)| signal.id)
        .collect();
    let broad = answers.broad();

    if broad >= YES || (!fired.is_empty() && broad > FLAG_FLOOR) {
        let (strength, signal) = if fired.is_empty() {
            (broad, &UNCLASSIFIED)
        } else {
            (broad.max(top_p), top)
        };
        let strong = strength >= 0.9;
        return Decision {
            outcome: Outcome::Malicious,
            top_signal: top.id,
            top_p,
            broad_p: broad,
            fired,
            classification: Some(signal.classification),
            severity: Some(if strong {
                signal.severity_high
            } else {
                signal.severity_low
            }),
            confidence: if strong {
                Confidence::High
            } else {
                Confidence::Medium
            },
            cwe: Some(signal.cwe),
            blocked_by: Vec::new(),
        };
    }

    let mut blocked_by = Vec::new();
    if broad > CLEAR {
        blocked_by.push("broad_question_not_clear");
    }
    if !fired.is_empty() {
        blocked_by.push("behaviour_question_fired");
    }
    if strong_static_linked {
        blocked_by.push("strong_static_finding");
    }
    if code_truncated {
        blocked_by.push("slice_truncated");
    }
    if !blocked_by.is_empty() {
        return Decision {
            outcome: Outcome::Uncertain,
            top_signal: top.id,
            top_p,
            broad_p: broad,
            fired,
            classification: None,
            severity: None,
            confidence: Confidence::Low,
            cwe: None,
            blocked_by,
        };
    }
    Decision {
        outcome: Outcome::Benign,
        top_signal: top.id,
        top_p,
        broad_p: broad,
        fired: Vec::new(),
        classification: Some("benign"),
        severity: Some(Severity::Low),
        confidence: if broad <= 0.1 {
            Confidence::High
        } else {
            Confidence::Medium
        },
        cwe: None,
        blocked_by: Vec::new(),
    }
}
