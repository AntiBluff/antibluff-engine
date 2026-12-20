use crate::load_skills_dir;
use antibluff_llm::jev::questions::{JevQuestionArrangement, QUESTIONS};
use antibluff_llm::prompts::{ContextTextOverrides, JevQuestionOverrides, JevQuestionTexts};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

#[test]
fn the_merge_keeps_the_caller_on_top() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("merge-skill");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: M\ndescription: Merge test\n---\nBody.\n",
    )
    .unwrap();
    fs::write(
        folder.join("questions.json"),
        r#"{"extra_question": {
            "instructions": "Extra?",
            "yes": "Yes",
            "no": "No"
        }}"#,
    )
    .unwrap();
    fs::write(
        folder.join("context.json"),
        r#"{"trust_models": {"npm": "Skill npm line.", "pypi": "Skill pypi line."}}"#,
    )
    .unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());

    let caller_questions = JevQuestionOverrides::from([(
        "extra_question".to_string(),
        JevQuestionTexts {
            instructions: Some("Caller wording.".to_string()),
            yes: Some("Caller yes.".to_string()),
            no: Some("Caller no.".to_string()),
            maps_to: None,
        },
    )]);
    let caller_arrangement = JevQuestionArrangement {
        order: vec!["sends_secrets_out".to_string()],
        disabled: BTreeSet::new(),
    };
    let caller_context = ContextTextOverrides {
        trust_models: BTreeMap::from([("npm".to_string(), "Caller npm line.".to_string())]),
        project_types: BTreeMap::new(),
    };
    let merged = catalog.merged_overrides(&caller_questions, &caller_arrangement, &caller_context);

    // The caller's wording wins over the skill's same-title entry.
    assert_eq!(
        merged.questions["extra_question"].instructions,
        Some("Caller wording.".to_string())
    );
    // The caller's order is kept as-is: the colliding title is already in it.
    assert_eq!(merged.arrangement.order, vec!["sends_secrets_out"]);
    // The caller's trust model wins; the skill fills the missing key.
    assert_eq!(
        merged.context.trust_models["npm"],
        "Caller npm line.".to_string()
    );
    assert_eq!(
        merged.context.trust_models["pypi"],
        "Skill pypi line.".to_string()
    );
}

#[test]
fn the_merge_appends_skill_titles_and_respects_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("append-skill");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: A\ndescription: Append test\n---\nBody.\n",
    )
    .unwrap();
    fs::write(
        folder.join("questions.json"),
        r#"{
            "kept_question": {"instructions": "K?", "yes": "Y", "no": "N"},
            "off_question": {"instructions": "O?", "yes": "Y", "no": "N"}
        }"#,
    )
    .unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());

    let caller_arrangement = JevQuestionArrangement {
        order: Vec::new(),
        disabled: BTreeSet::from(["off_question".to_string()]),
    };
    let merged = catalog.merged_overrides(
        &JevQuestionOverrides::new(),
        &caller_arrangement,
        &ContextTextOverrides::default(),
    );
    // An empty caller order materializes the calibrated catalog order…
    assert_eq!(merged.arrangement.order.len(), QUESTIONS.len() + 1);
    assert_eq!(
        merged.arrangement.order.last().map(String::as_str),
        Some("kept_question")
    );
    // …but never resurrects a title the caller disabled.
    assert!(!merged
        .arrangement
        .order
        .contains(&"off_question".to_string()));
    assert!(!merged.questions.contains_key("off_question"));
}
