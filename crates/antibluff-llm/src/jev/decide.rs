//! Turns Jev's probabilities into a verdict, and a malicious verdict into a finding.
//!
//! The broad question decides; the behaviour questions only name what was found. The cuts were
//! tuned on about 26,000 labelled packages and held on a sample that was not used to pick them.

mod finding;
mod rules;
mod types;

pub use finding::build_finding;
pub use rules::decide;
pub use types::{Answers, Decision, Outcome, Signal, CLEAR, FLAG_FLOOR, MALICIOUS_SIGNALS, YES};
