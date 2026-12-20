use super::{write_skill, VALID_SKILL};
use crate::loader::MAX_SKILLS;
use crate::{load_skills_dir, MAX_BODY_CHARS};
use antibluff_llm::agent::AgentSkills;
use std::collections::BTreeSet;
use std::path::Path;

#[test]
fn a_missing_directory_is_an_empty_catalog() {
    let catalog = load_skills_dir(Path::new("/nonexistent-skills-dir"), &BTreeSet::new());
    assert!(catalog.is_empty());
    assert!(catalog.warnings.is_empty());
    assert_eq!(catalog.digest, "");
}

#[test]
fn a_valid_skill_loads_with_its_fields() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(dir.path(), "beacon-lookalikes", VALID_SKILL);
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert_eq!(catalog.len(), 1);
    assert!(catalog.warnings.is_empty());
    let skill = &catalog.skills["beacon-lookalikes"];
    assert_eq!(skill.name, "Beacon lookalikes");
    assert!(skill.description.starts_with("Use when a package pings"));
    assert_eq!(skill.ecosystems, vec!["npm", "pypi"]);
    assert!(skill.body.contains("webhook or raw-IP destination"));
    assert!(!catalog.digest.is_empty());
}

#[test]
fn quoted_frontmatter_values_are_unquoted() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(
        dir.path(),
        "quoted",
        "---\nname: \"Quoted name\"\ndescription: 'Single quoted line'\n---\nBody text.\n",
    );
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    let skill = &catalog.skills["quoted"];
    assert_eq!(skill.name, "Quoted name");
    assert_eq!(skill.description, "Single quoted line");
}

#[test]
fn a_skill_without_a_description_is_skipped_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(
        dir.path(),
        "no-desc",
        "---\nname: No description\n---\nBody.\n",
    );
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.is_empty());
    assert_eq!(catalog.warnings.len(), 1);
    assert!(catalog.warnings[0].contains("description"));
}

#[test]
fn a_skill_without_frontmatter_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(dir.path(), "no-fm", "Just a body, no frontmatter at all.\n");
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.is_empty());
    assert!(catalog.warnings[0].contains("frontmatter"));
}

#[test]
fn an_oversized_body_is_skipped_not_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let body = "x".repeat(MAX_BODY_CHARS + 1);
    write_skill(
        dir.path(),
        "big",
        &format!("---\nname: Big\ndescription: Too big\n---\n{body}\n"),
    );
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.is_empty());
    assert!(catalog.warnings[0].contains("longer than"));
}

#[test]
fn non_kebab_folder_names_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(dir.path(), "Bad_Name", VALID_SKILL);
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert!(catalog.is_empty());
    assert!(catalog.warnings[0].contains("Bad_Name"));
}

#[test]
fn disabled_ids_are_excluded_from_the_catalog_and_digest() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(dir.path(), "on", VALID_SKILL);
    write_skill(dir.path(), "off", VALID_SKILL);
    let all = load_skills_dir(dir.path(), &BTreeSet::new());
    let disabled = load_skills_dir(dir.path(), &BTreeSet::from(["off".to_string()]));
    assert_eq!(all.len(), 2);
    assert_eq!(disabled.len(), 1);
    assert!(disabled.skills.contains_key("on"));
    assert_ne!(all.digest, disabled.digest);
}

#[test]
fn the_digest_tracks_body_and_payload_edits() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(dir.path(), "s", VALID_SKILL);
    let first = load_skills_dir(dir.path(), &BTreeSet::new());
    let again = load_skills_dir(dir.path(), &BTreeSet::new());
    assert_eq!(first.digest, again.digest, "same content, same digest");

    write_skill(
        dir.path(),
        "s",
        &VALID_SKILL.replace("webhook", "discord webhook"),
    );
    let edited = load_skills_dir(dir.path(), &BTreeSet::new());
    assert_ne!(first.digest, edited.digest);
}

#[test]
fn agent_skills_maps_the_catalog() {
    let dir = tempfile::tempdir().unwrap();
    write_skill(dir.path(), "mapped", VALID_SKILL);
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    let skills = catalog.agent_skills();
    assert_eq!(skills.len(), 1);
    assert_eq!(skills.entries()[0].id, "mapped");
    assert_eq!(skills.entries()[0].name, "Beacon lookalikes");
    assert_eq!(skills.entries()[0].ecosystems, vec!["npm", "pypi"]);
    assert!(skills.entries()[0].body.contains("webhook"));
    assert_eq!(skills.digest, catalog.digest);
    // The empty catalog is byte-identical "no skills".
    assert!(AgentSkills::default().is_empty());
}

#[test]
fn the_skills_cap_warns_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    for index in 0..(MAX_SKILLS + 2) {
        write_skill(
            dir.path(),
            &format!("skill-{index:03}"),
            &format!("---\nname: S{index}\ndescription: Skill {index}\n---\nBody {index}.\n"),
        );
    }
    let catalog = load_skills_dir(dir.path(), &BTreeSet::new());
    assert_eq!(catalog.len(), MAX_SKILLS);
    assert!(catalog.warnings.iter().any(|w| w.contains("skill folders")));
}
