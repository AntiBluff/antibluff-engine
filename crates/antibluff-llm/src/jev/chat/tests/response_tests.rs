use super::resolved;
use super::{default_questions, parse_response, usage, ResolvedQuestion};
use serde_json::json;

/// A full answer map for the default question set: every question at 0.0
/// except the given overrides, wrapped in the response contract.
fn answers_json(overrides: &[(&str, f64)]) -> String {
    let mut map = serde_json::Map::new();
    for q in default_questions() {
        let p = overrides
            .iter()
            .find(|(id, _)| *id == q.id)
            .map(|&(_, p)| p)
            .unwrap_or(0.0);
        map.insert(q.id, json!(p));
    }
    json!({ "answers": map }).to_string()
}

#[test]
fn plain_number_answers_are_filed_under_the_built_in_they_feed() {
    let questions = resolved();
    let content = answers_json(&[
        ("malicious_overall", 0.93),
        ("sends_secrets_out", 0.88),
        ("unsafe_input_to_sink", 0.1),
    ]);
    let doc = json!({"choices": [{"message": {"content": content}}]});
    let answers = parse_response(&doc, &questions).unwrap();
    assert_eq!(answers.broad(), 0.93);
    assert_eq!(answers.get("sends_secrets_out"), 0.88);
    assert_eq!(answers.get("unsafe_input_to_sink"), 0.1);
    assert_eq!(
        answers.get("opens_remote_shell"),
        0.0,
        "unanswered reads as 0"
    );
    // Questions the model left out make the whole answer an error.
    let short = r#"{"answers": {"malicious_overall": 0.5}}"#;
    let doc = json!({"choices": [{"message": {"content": short}}]});
    assert!(parse_response(&doc, &questions).is_err());
}

#[test]
fn a_renamed_question_answers_under_its_title_and_feeds_its_built_in() {
    let questions = vec![ResolvedQuestion {
        id: "is_it_malicious".into(),
        maps_to: Some("malicious_overall"),
        instructions: "Is `code` malicious?".into(),
        yes: "It acts against the installer".into(),
        no: "Ordinary library code".into(),
    }];
    let content = r#"{"answers": {"is_it_malicious": 0.7}}"#;
    let doc = json!({"choices": [{"message": {"content": content}}]});
    let answers = parse_response(&doc, &questions).unwrap();
    assert_eq!(
        answers.broad(),
        0.7,
        "the answer is filed under the built-in"
    );
}

#[test]
fn fenced_prose_and_bare_answer_maps_are_tolerated() {
    let questions = resolved();
    let fenced = json!({
        "choices": [{"message": {"content":
            "Here is my judgement:\n```json\n{\"answers\": {\"malicious_overall\": 0.2, \"sends_secrets_out\": 0.1, \"sends_host_info_out\": 0.05, \"downloads_and_runs_code\": 0.0, \"opens_remote_shell\": 0.0, \"runs_hidden_payload\": 0.0, \"contacts_unrelated_host\": 0.0, \"installs_persistence\": 0.0, \"acts_at_install_time\": 0.0, \"unrelated_to_declared_purpose\": 0.0, \"unsafe_input_to_sink\": 0.3}}\n```"
        }}]
    });
    assert!(parse_response(&fenced, &questions).is_ok());

    let bare = json!({
        "choices": [{"message": {"content":
            "{\"malicious_overall\": 0.2, \"sends_secrets_out\": 0.1, \"sends_host_info_out\": 0.05, \"downloads_and_runs_code\": 0.0, \"opens_remote_shell\": 0.0, \"runs_hidden_payload\": 0.0, \"contacts_unrelated_host\": 0.0, \"installs_persistence\": 0.0, \"acts_at_install_time\": 0.0, \"unrelated_to_declared_purpose\": 0.0, \"unsafe_input_to_sink\": 0.3}"
        }}]
    });
    assert!(parse_response(&bare, &questions).is_ok());
}

#[test]
fn out_of_range_probabilities_are_clamped_not_rejected() {
    let questions = resolved();
    let content = "{\"answers\": {\"malicious_overall\": 90, \"sends_secrets_out\": 0.5, \"sends_host_info_out\": 0.1, \"downloads_and_runs_code\": -4, \"opens_remote_shell\": 0.0, \"runs_hidden_payload\": 0.0, \"contacts_unrelated_host\": 0.0, \"installs_persistence\": 0.0, \"acts_at_install_time\": 0.0, \"unrelated_to_declared_purpose\": 0.0, \"unsafe_input_to_sink\": 0.0}}";
    let doc = json!({"choices": [{"message": {"content": content}}]});
    let answers = parse_response(&doc, &questions).unwrap();
    assert_eq!(answers.broad(), 1.0, "90 clamps to full weight");
    assert_eq!(
        answers.get("downloads_and_runs_code"),
        0.0,
        "negative clamps to zero"
    );
}

#[test]
fn the_nested_noul_shape_is_accepted_from_a_mimicking_model() {
    let questions = resolved();
    let content = "{\"answers\": {\"malicious_overall\": {\"noul\": 0.6}, \"sends_secrets_out\": {\"noul\": 0.2}, \"sends_host_info_out\": {\"noul\": 0.1}, \"downloads_and_runs_code\": {\"noul\": 0.0}, \"opens_remote_shell\": {\"noul\": 0.0}, \"runs_hidden_payload\": {\"noul\": 0.0}, \"contacts_unrelated_host\": {\"noul\": 0.0}, \"installs_persistence\": {\"noul\": 0.0}, \"acts_at_install_time\": {\"noul\": 0.0}, \"unrelated_to_declared_purpose\": {\"noul\": 0.0}, \"unsafe_input_to_sink\": {\"noul\": 0.0}}}";
    let doc = json!({"choices": [{"message": {"content": content}}]});
    assert_eq!(parse_response(&doc, &questions).unwrap().broad(), 0.6);
}

#[test]
fn a_response_without_message_content_is_an_error() {
    let questions = resolved();
    let empty = json!({"choices": []});
    assert!(parse_response(&empty, &questions).is_err());
    let not_json = json!({"choices": [{"message": {"content": "I cannot answer that."}}]});
    assert!(parse_response(&not_json, &questions).is_err());
}

#[test]
fn usage_reads_both_provider_shapes() {
    let openai = json!({"usage": {"prompt_tokens": 120, "completion_tokens": 30}});
    assert_eq!(usage(&openai), (120, 30));
    let sarvam = json!({"usage": {"input_tokens": 10, "output_tokens": 4}});
    assert_eq!(usage(&sarvam), (10, 4));
    let none = json!({});
    assert_eq!(usage(&none), (0, 0));
}
