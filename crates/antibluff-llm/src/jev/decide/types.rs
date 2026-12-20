//! Signal definitions, thresholds, answer parsing, and decision types for Jev.

use super::super::questions::{ResolvedQuestion, BROAD};
use antibluff_core::{Confidence, Severity};
use serde_json::Value;
use std::collections::BTreeMap;

/// At or above this a question is a clear yes.
pub const YES: f64 = 0.7;
/// The broad question must be at or below this before code is cleared.
pub const CLEAR: f64 = 0.15;
/// A behaviour question that is a clear yes flags the code only when the broad question is
/// above this; below it the code is left undecided.
pub const FLAG_FLOOR: f64 = 0.5;

pub struct Signal {
    pub id: &'static str,
    pub classification: &'static str,
    /// Severity when the probability is 0.9 or more, and below that.
    pub severity_high: Severity,
    pub severity_low: Severity,
    pub cwe: &'static str,
}

pub const MALICIOUS_SIGNALS: &[Signal] = &[
    Signal {
        id: "opens_remote_shell",
        classification: "reverse_shell",
        severity_high: Severity::Critical,
        severity_low: Severity::High,
        cwe: "CWE-506",
    },
    Signal {
        id: "sends_secrets_out",
        classification: "credential_exfiltration",
        severity_high: Severity::Critical,
        severity_low: Severity::High,
        cwe: "CWE-200",
    },
    Signal {
        id: "downloads_and_runs_code",
        classification: "remote_control_c2",
        severity_high: Severity::Critical,
        severity_low: Severity::High,
        cwe: "CWE-494",
    },
    Signal {
        id: "runs_hidden_payload",
        classification: "backdoor_obfuscation",
        severity_high: Severity::Critical,
        severity_low: Severity::High,
        cwe: "CWE-506",
    },
    Signal {
        id: "sends_host_info_out",
        classification: "remote_control_c2",
        severity_high: Severity::High,
        severity_low: Severity::High,
        cwe: "CWE-200",
    },
    Signal {
        id: "contacts_unrelated_host",
        classification: "remote_control_c2",
        severity_high: Severity::High,
        severity_low: Severity::Medium,
        cwe: "CWE-506",
    },
    Signal {
        id: "installs_persistence",
        classification: "persistence",
        severity_high: Severity::High,
        severity_low: Severity::High,
        cwe: "CWE-506",
    },
];

/// What code is called when the broad question says malicious and no behaviour question
/// explains why.
pub(super) const UNCLASSIFIED: Signal = Signal {
    id: "",
    classification: "backdoor_obfuscation",
    severity_high: Severity::High,
    severity_low: Severity::Medium,
    cwe: "CWE-506",
};

/// One probability per question.
#[derive(Debug, Clone, PartialEq)]
pub struct Answers(pub BTreeMap<String, f64>);

impl Answers {
    /// File one answer per expected question: `probe` reads each question's
    /// probability out of a response, and the answer is stored under the
    /// built-in it feeds (`maps_to`), or under its own title when it feeds
    /// nothing. An answer missing for any of them is an error.
    fn file(
        expected: &[ResolvedQuestion],
        mut probe: impl FnMut(&ResolvedQuestion) -> Option<f64>,
    ) -> Result<Self, String> {
        let mut out = BTreeMap::new();
        let mut missing = Vec::new();
        for q in expected {
            match probe(q) {
                Some(p) => {
                    out.insert(q.maps_to.unwrap_or(q.id.as_str()).to_string(), p);
                }
                None => missing.push(q.id.as_str()),
            }
        }
        if missing.is_empty() {
            Ok(Self(out))
        } else {
            Err(format!("response lacks answers for {missing:?}"))
        }
    }

    /// Read `{"answers": {id: {"noul": p}}}` for the questions the request
    /// actually asked (`expected`).
    pub fn from_response(doc: &Value, expected: &[ResolvedQuestion]) -> Result<Self, String> {
        let answers = doc
            .get("answers")
            .ok_or_else(|| "response has no `answers`".to_string())?;
        Self::file(expected, |q| {
            answers
                .get(q.id.as_str())
                .and_then(|a| a.get("noul"))
                .and_then(Value::as_f64)
        })
    }

    /// Read the chat protocol's answer map for the questions the request
    /// actually asked, clamping probabilities to `[0.0, 1.0]`.
    pub fn from_chat_json(doc: &Value, expected: &[ResolvedQuestion]) -> Result<Self, String> {
        Self::file(expected, |q| {
            doc.get(q.id.as_str())
                .and_then(|a| a.as_f64().or_else(|| a.get("noul").and_then(Value::as_f64)))
                .map(|p| p.clamp(0.0, 1.0))
        })
    }

    pub fn get(&self, id: &str) -> f64 {
        self.0.get(id).copied().unwrap_or(0.0)
    }

    pub fn broad(&self) -> f64 {
        self.get(BROAD)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Malicious,
    /// Jev could not decide, or a guard forbids clearing. Never read as benign.
    Uncertain,
    Benign,
}

impl Outcome {
    /// Malicious if any is, uncertain if any is, benign only if all are (or there are none).
    pub fn combine(outcomes: impl IntoIterator<Item = Outcome>) -> Outcome {
        let mut combined = Outcome::Benign;
        for outcome in outcomes {
            match outcome {
                Outcome::Malicious => return Outcome::Malicious,
                Outcome::Uncertain => combined = Outcome::Uncertain,
                Outcome::Benign => {}
            }
        }
        combined
    }
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub outcome: Outcome,
    /// The behaviour question with the highest probability, fired or not.
    pub top_signal: &'static str,
    pub top_p: f64,
    pub broad_p: f64,
    /// Behaviour questions at or above `YES`, strongest first.
    pub fired: Vec<&'static str>,
    pub classification: Option<&'static str>,
    pub severity: Option<Severity>,
    pub confidence: Confidence,
    pub cwe: Option<&'static str>,
    /// Why code that no question flagged was still not cleared.
    pub blocked_by: Vec<&'static str>,
}

impl Decision {
    /// The probability a malicious verdict rests on.
    pub fn strength(&self) -> f64 {
        if self.fired.is_empty() {
            self.broad_p
        } else {
            self.broad_p.max(self.top_p)
        }
    }
}
