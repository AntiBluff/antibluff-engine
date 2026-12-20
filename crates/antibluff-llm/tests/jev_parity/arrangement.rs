use antibluff_llm::jev::decide::Answers;
use antibluff_llm::jev::questions::{resolve_questions, JevQuestionArrangement, BROAD, QUESTIONS};
use antibluff_llm::prompts::JevQuestionTexts;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn the_arrangement_edits_the_set_while_defaults_stay_calibrated() {
    // Disabling and reordering: only the asked set and its order move.
    let overrides: BTreeMap<String, JevQuestionTexts> = BTreeMap::new();
    let arrangement = JevQuestionArrangement {
        order: vec![
            "malicious_overall".to_string(),
            "sends_secrets_out".to_string(),
        ],
        disabled: BTreeSet::from(["sends_secrets_out".to_string()]),
    };
    let resolved = resolve_questions(&overrides, &arrangement);
    assert_eq!(
        resolved.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(),
        vec!["malicious_overall"]
    );
    assert_eq!(resolved[0].maps_to, Some(BROAD));

    // A renamed built-in: asked under the new title, its answer still feeds
    // the built-in signal, and a blank field falls back to the built-in's
    // calibrated wording.
    let overrides = BTreeMap::from([(
        "leaks_secrets".to_string(),
        JevQuestionTexts {
            instructions: Some("Custom: does the code leak secrets?".to_string()),
            yes: None,
            no: None,
            maps_to: Some("sends_secrets_out".to_string()),
        },
    )]);
    let arrangement = JevQuestionArrangement {
        order: vec!["leaks_secrets".to_string()],
        disabled: BTreeSet::new(),
    };
    let resolved = resolve_questions(&overrides, &arrangement);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].id, "leaks_secrets");
    assert_eq!(resolved[0].maps_to, Some("sends_secrets_out"));
    assert_eq!(
        resolved[0].instructions,
        "Custom: does the code leak secrets?"
    );
    assert_eq!(resolved[0].yes, QUESTIONS[0].yes, "blank falls back");

    // A custom question needs all three texts; a partial one is skipped.
    let overrides = BTreeMap::from([(
        "phones_home".to_string(),
        JevQuestionTexts {
            instructions: Some("Does the code phone home?".to_string()),
            yes: Some("Sends data to a host unrelated to its purpose.".to_string()),
            no: None,
            maps_to: None,
        },
    )]);
    let partial_arrangement = JevQuestionArrangement {
        order: vec!["phones_home".to_string()],
        disabled: BTreeSet::new(),
    };
    let resolved = resolve_questions(&overrides, &partial_arrangement);
    assert!(
        resolved.is_empty(),
        "a custom without both criteria is skipped"
    );
    let overrides = BTreeMap::from([(
        "phones_home".to_string(),
        JevQuestionTexts {
            instructions: Some("Does the code phone home?".to_string()),
            yes: Some("Sends data to a host unrelated to its purpose.".to_string()),
            no: Some("All requests go to documented endpoints.".to_string()),
            maps_to: None,
        },
    )]);
    let arrangement = JevQuestionArrangement {
        order: vec![
            "phones_home".to_string(),
            "unknown_without_wording".to_string(),
            "malicious_overall".to_string(),
            "malicious_overall".to_string(),
        ],
        disabled: BTreeSet::new(),
    };
    let resolved = resolve_questions(&overrides, &arrangement);
    assert_eq!(
        resolved.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(),
        vec!["phones_home", "malicious_overall"],
        "unknown ids without wording and duplicates are skipped"
    );
    assert_eq!(resolved[0].maps_to, None, "a custom question feeds nothing");
    assert_eq!(resolved[1].maps_to, Some(BROAD));
}

#[test]
fn answers_arrive_filed_under_the_built_in_they_feed() {
    let expected = resolve_questions(
        &BTreeMap::from([
            (
                "leaks_secrets".to_string(),
                JevQuestionTexts {
                    instructions: Some("Does the code leak secrets?".to_string()),
                    yes: Some("It does.".to_string()),
                    no: Some("It does not.".to_string()),
                    maps_to: Some("sends_secrets_out".to_string()),
                },
            ),
            (
                "phones_home".to_string(),
                JevQuestionTexts {
                    instructions: Some("Does the code phone home?".to_string()),
                    yes: Some("Sends data to a host unrelated to its purpose.".to_string()),
                    no: Some("All requests go to documented endpoints.".to_string()),
                    maps_to: None,
                },
            ),
        ]),
        &JevQuestionArrangement {
            order: vec![
                "leaks_secrets".to_string(),
                "phones_home".to_string(),
                "malicious_overall".to_string(),
            ],
            disabled: BTreeSet::new(),
        },
    );
    let doc = serde_json::json!({
        "answers": {
            "leaks_secrets": { "noul": 0.9 },
            "phones_home": { "noul": 0.6 },
            "malicious_overall": { "noul": 0.05 }
        }
    });
    let answers = Answers::from_response(&doc, &expected).unwrap();
    assert_eq!(answers.get("sends_secrets_out"), 0.9);
    assert_eq!(answers.get("phones_home"), 0.6);
    assert_eq!(answers.get(BROAD), 0.05);
    let partial = serde_json::json!({
        "answers": {
            "leaks_secrets": { "noul": 0.9 },
            "malicious_overall": { "noul": 0.05 }
        }
    });
    let error = Answers::from_response(&partial, &expected).unwrap_err();
    assert!(error.contains("phones_home"), "{error}");
}
