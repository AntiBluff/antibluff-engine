use super::{fixture, long_code, package, questions, unit};
use antibluff_llm::jev::questions::{
    build_request, code_parts, resolve_questions, JevQuestionArrangement, QUESTIONS,
};
use antibluff_llm::prompts::JevQuestionTexts;
use serde_json::Value;
use std::collections::BTreeMap;

#[test]
fn request_for_a_short_slice_matches_the_harness_byte_for_byte() {
    let code = "const https = require('https');\n\tconst t = process.env.NPM_TOKEN; // caf\u{e9} \\ \"q\"\nhttps.request({host: 'h.example.test'}).end(t);\n";
    let unit = unit(code.to_string(), 41);
    let parts = code_parts(&unit.code);
    assert_eq!(parts.len(), 1);
    let package = package();
    let body = serde_json::to_string(&build_request(
        "jev-1.14.0",
        &package,
        &unit,
        &parts,
        0,
        &questions(),
    ))
    .unwrap();
    assert_eq!(body, fixture("jev_request_single.json"));
}

#[test]
fn request_for_one_part_of_a_long_slice_matches_the_harness_byte_for_byte() {
    let unit = unit(long_code(), 402);
    let parts = code_parts(&unit.code);
    assert!(parts.len() > 2);
    let package = package();
    let body = serde_json::to_string(&build_request(
        "jev-1.14.0",
        &package,
        &unit,
        &parts,
        1,
        &questions(),
    ))
    .unwrap();
    assert_eq!(body, fixture("jev_request_part.json"));
}

#[test]
fn question_overrides_change_the_request_and_blank_ones_do_not() {
    let unit = unit("const a = 1;\n".to_string(), 2);
    let parts = code_parts(&unit.code);
    let package = package();
    let default_body = serde_json::to_string(&build_request(
        "jev-1.14.0",
        &package,
        &unit,
        &parts,
        0,
        &questions(),
    ))
    .unwrap();

    // A blank override counts as absent: the request is the default one.
    let blank = resolve_questions(
        &BTreeMap::from([(
            "sends_secrets_out".to_string(),
            JevQuestionTexts {
                instructions: Some("   ".to_string()),
                yes: None,
                no: Some(String::new()),
                maps_to: None,
            },
        )]),
        &JevQuestionArrangement::default(),
    );
    assert_eq!(
        serde_json::to_string(&build_request(
            "jev-1.14.0",
            &package,
            &unit,
            &parts,
            0,
            &blank
        ))
        .unwrap(),
        default_body
    );

    // A real override reaches the request bytes, and nothing else moves: ids
    // and question order stay the calibrated ones.
    let overridden = resolve_questions(
        &BTreeMap::from([(
            "sends_secrets_out".to_string(),
            JevQuestionTexts {
                instructions: Some("Custom wording.".to_string()),
                yes: None,
                no: None,
                maps_to: None,
            },
        )]),
        &JevQuestionArrangement::default(),
    );
    let body: Value = serde_json::from_str(
        &serde_json::to_string(&build_request(
            "jev-1.14.0",
            &package,
            &unit,
            &parts,
            0,
            &overridden,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body["questions"]["sends_secrets_out"]["instructions"],
        "Custom wording."
    );
    assert_eq!(
        body["questions"]["sends_secrets_out"]["criteria"]["true"],
        QUESTIONS[0].yes
    );
    // The full calibrated id set is unchanged: ids and their count never move.
    let mut ids: Vec<&str> = body["questions"]
        .as_object()
        .unwrap()
        .keys()
        .map(|key| key.as_str())
        .collect();
    ids.sort_unstable();
    let mut calibrated: Vec<&str> = QUESTIONS.iter().map(|q| q.id).collect();
    calibrated.sort_unstable();
    assert_eq!(ids, calibrated);
}
