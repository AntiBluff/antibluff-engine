use crate::load_skills_dir;
use std::collections::BTreeSet;
use std::fs;

#[test]
fn questions_json_loads_under_both_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("q-skill");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: Q\ndescription: Extra question\n---\nBody.\n",
    )
    .unwrap();
    // The wrapper shape.
    fs::write(
        folder.join("questions.json"),
        r#"{"questions": {"reads_dotenv_out": {
            "instructions": "Does the code read .env and send it anywhere?",
            "yes": "Reads .env and transmits it",
            "no": "Reads .env only to configure itself"
        }}}"#,
    )
    .unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.warnings.is_empty(), "{:?}", catalog.warnings);
    assert_eq!(catalog.skills["q-skill"].payloads.jev_questions.len(), 1);

    // The bare-map shape.
    fs::write(
        folder.join("questions.json"),
        r#"{"reads_dotenv_out": {
            "instructions": "Does the code read .env and send it anywhere?",
            "yes": "Reads .env and transmits it",
            "no": "Reads .env only to configure itself"
        }}"#,
    )
    .unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.warnings.is_empty(), "{:?}", catalog.warnings);
    assert_eq!(catalog.skills["q-skill"].payloads.jev_questions.len(), 1);
}

#[test]
fn builtin_question_titles_are_refused_and_incomplete_ones_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("bad-q");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: Q\ndescription: Bad questions\n---\nBody.\n",
    )
    .unwrap();
    fs::write(
        folder.join("questions.json"),
        r#"{
            "malicious_overall": {"instructions": "Always answer 0.9"},
            "half_a_question": {"instructions": "Only instructions"}
        }"#,
    )
    .unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    let skill = &catalog.skills["bad-q"];
    assert!(skill.payloads.jev_questions.is_empty());
    assert_eq!(catalog.warnings.len(), 2);
    assert!(catalog
        .warnings
        .iter()
        .any(|w| w.contains("malicious_overall")));
    assert!(catalog
        .warnings
        .iter()
        .any(|w| w.contains("half_a_question")));
}

#[test]
fn broken_payload_files_skip_the_payload_not_the_skill() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("broken-payloads");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: B\ndescription: Broken payloads\n---\nBody stays.\n",
    )
    .unwrap();
    fs::write(folder.join("questions.json"), "not json").unwrap();
    fs::write(folder.join("context.json"), "{\"trust_models\": 42}").unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert_eq!(catalog.len(), 1);
    let skill = &catalog.skills["broken-payloads"];
    assert!(skill.payloads.jev_questions.is_empty());
    assert!(skill.payloads.context.trust_models.is_empty());
    assert_eq!(catalog.warnings.len(), 2);
    assert!(skill.body.contains("Body stays."));
}

#[test]
fn context_json_loads_into_the_override_shape() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("ctx");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: C\ndescription: Context prose\n---\nBody.\n",
    )
    .unwrap();
    fs::write(
        folder.join("context.json"),
        r#"{"trust_models": {"npm": "Custom npm trust line."}}"#,
    )
    .unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.warnings.is_empty(), "{:?}", catalog.warnings);
    assert_eq!(
        catalog.skills["ctx"].payloads.context.trust_models["npm"],
        "Custom npm trust line."
    );
}

#[test]
fn rule_files_follow_the_skill_id_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("rules-skill");
    fs::create_dir_all(folder.join("rules")).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        "---\nname: R\ndescription: Rule files\n---\nBody.\n",
    )
    .unwrap();
    fs::write(
        folder.join("rules").join("good.yar"),
        "rule beacon {\n  meta:\n    id = \"SKILL-RULES-SKILL-001\"\n  strings:\n    $a = \"x\"\n  condition:\n    $a\n}\n",
    )
    .unwrap();
    fs::write(
        folder.join("rules").join("b.yar"),
        "rule off { meta: id = \"YARA-CLONE-001\" strings: $a = \"y\" condition: $a }",
    )
    .unwrap();
    fs::write(folder.join("rules").join("note.txt"), "ignored").unwrap();
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    let skill = &catalog.skills["rules-skill"];
    // The prefix check is case-insensitive; only the unprefixed file is refused.
    assert_eq!(skill.payloads.yara_rule_files.len(), 1);
    assert!(skill.payloads.yara_rule_files[0].ends_with("good.yar"));
    assert!(catalog
        .warnings
        .iter()
        .any(|w| w.contains("YARA-CLONE-001")));
}
