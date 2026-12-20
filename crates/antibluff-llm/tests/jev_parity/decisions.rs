use super::{fixture, questions};
use antibluff_core::{Confidence, Severity};
use antibluff_llm::jev::decide::{decide, Answers, Outcome};
use antibluff_llm::jev::questions::{code_parts, parts_to_send, MAX_PARTS, QUESTIONS};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[test]
fn long_code_is_split_where_the_harness_splits_it() {
    let cases: Vec<Value> = serde_json::from_str(&fixture("jev_parts.json")).unwrap();
    assert!(cases.len() >= 5);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expected: Vec<&str> = case["parts_sha256"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let got: Vec<String> = code_parts(case["text"].as_str().unwrap())
            .iter()
            .map(|part| hex::encode(Sha256::digest(part.as_bytes())))
            .collect();
        assert_eq!(got, expected, "{name}");
    }
}

#[test]
fn over_long_slices_send_only_their_first_and_last_parts() {
    assert_eq!(parts_to_send(1), vec![0]);
    assert_eq!(parts_to_send(MAX_PARTS), (0..MAX_PARTS).collect::<Vec<_>>());
    let sent = parts_to_send(MAX_PARTS + 30);
    assert_eq!(sent.len(), MAX_PARTS);
    assert_eq!(
        sent[..MAX_PARTS / 2],
        (0..MAX_PARTS / 2).collect::<Vec<_>>()[..]
    );
    assert_eq!(sent[MAX_PARTS / 2], 80);
    assert_eq!(*sent.last().unwrap(), MAX_PARTS + 29);
}

#[test]
fn verdicts_match_the_harness_for_the_same_answers() {
    let cases: Vec<Value> = serde_json::from_str(&fixture("jev_decide.json")).unwrap();
    assert!(cases.len() >= 800);
    let mut seen = [0usize; 3];
    for (n, case) in cases.iter().enumerate() {
        let nouls: BTreeMap<String, f64> = serde_json::from_value(case["nouls"].clone()).unwrap();
        assert_eq!(nouls.len(), QUESTIONS.len());
        let decision = decide(
            &Answers(nouls),
            case["strong_static_linked"].as_bool().unwrap(),
            case["code_truncated"].as_bool().unwrap(),
        );
        let outcome = match decision.outcome {
            Outcome::Malicious => "malicious",
            Outcome::Uncertain => "uncertain",
            Outcome::Benign => "benign",
        };
        assert_eq!(
            outcome,
            case["outcome"].as_str().unwrap(),
            "case {n}: {case}"
        );
        seen[decision.outcome as usize] += 1;
        assert_eq!(
            decision.top_signal,
            case["top_signal"].as_str().unwrap(),
            "case {n}"
        );
        assert_eq!(
            decision.classification,
            case["classification"].as_str(),
            "case {n}"
        );
        let severity = decision.severity.map(|s| match s {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        });
        assert_eq!(severity, case["severity"].as_str(), "case {n}");
        let confidence = match decision.confidence {
            Confidence::High => "HIGH",
            Confidence::Medium => "MEDIUM",
            Confidence::Low => "LOW",
        };
        assert_eq!(confidence, case["confidence"].as_str().unwrap(), "case {n}");
        assert_eq!(decision.cwe, case["cwe_id"].as_str(), "case {n}");
        let fired: Vec<&str> = case["fired"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(decision.fired, fired, "case {n}");
        let blocked: Vec<&str> = case["blocked_by"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(decision.blocked_by, blocked, "case {n}");
    }
    // The fixture must exercise every verdict, or the test proves nothing.
    assert!(seen.iter().all(|count| *count >= 30), "{seen:?}");
}

#[test]
fn a_partial_response_is_an_error_not_a_verdict() {
    let mut answers = serde_json::Map::new();
    for q in QUESTIONS.iter().skip(1) {
        answers.insert(q.id.to_string(), serde_json::json!({ "noul": 0.01 }));
    }
    let doc = serde_json::json!({ "answers": answers });
    let error = Answers::from_response(&doc, &questions()).unwrap_err();
    assert!(error.contains(QUESTIONS[0].id), "{error}");
}
