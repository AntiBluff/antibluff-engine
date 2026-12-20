use crate::catalog::{SkillCatalog, SkillDefinition};
use crate::digest::compute_digest;
use crate::parser::{non_blank_field, parse_frontmatter, valid_skill_id};
use crate::payloads::load_skill_payloads;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Most skills one catalog keeps; further folders are skipped with a warning.
pub(crate) const MAX_SKILLS: usize = 64;
/// Longest guidance body (characters after the frontmatter). A longer body
/// skips the skill rather than truncating mid-thought into the model prompt.
pub const MAX_BODY_CHARS: usize = 12_000;
/// Longest one-line description — the line the agent's catalog section prints.
const MAX_DESCRIPTION_CHARS: usize = 600;
/// Longest display name.
const MAX_NAME_CHARS: usize = 120;

/// Load every skill folder under `dir`, skipping the ids in `disabled`.
///
/// A missing or unreadable directory is an empty catalog — never an error:
/// unconfigured means unchanged scans. Folder names must be lowercase
/// kebab-case (`[a-z0-9-]`, no leading or trailing dash); anything else is
/// skipped with a warning, as is each skill whose `SKILL.md` is missing,
/// malformed, oversized, or lacks the required frontmatter. Payload problems
/// (`questions.json` / `context.json` / `rules/*.yar`) skip only the payload;
/// the skill still loads with its guidance.
#[must_use]
pub fn load_skills_dir(dir: &Path, disabled: &BTreeSet<String>) -> SkillCatalog {
    let mut catalog = SkillCatalog::default();
    let Ok(entries) = std::fs::read_dir(dir) else {
        // Unconfigured, or unreadable for reasons the operator will see in the
        // folder picker: scans run exactly as they did before.
        return catalog;
    };
    let mut folders: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    folders.sort();

    for folder in folders {
        if catalog.skills.len() >= MAX_SKILLS {
            catalog.warnings.push(format!(
                "more than {MAX_SKILLS} skill folders; the rest are skipped"
            ));
            break;
        }
        let Some(raw_id) = folder.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if raw_id.starts_with('.') {
            continue;
        }
        if !valid_skill_id(raw_id) {
            catalog.warnings.push(format!(
                "skill folder `{raw_id}` is not a lowercase kebab-case id ([a-z0-9-], no leading or trailing dash); skipped"
            ));
            continue;
        }
        if disabled.contains(raw_id) {
            continue;
        }
        let (skill, mut warnings) = load_skill_folder(&folder, raw_id);
        catalog.warnings.append(&mut warnings);
        if let Some(skill) = skill {
            catalog.skills.insert(raw_id.to_string(), skill);
        }
    }
    catalog.digest = compute_digest(&catalog.skills);
    catalog
}

/// Load one `<dir>/<id>/` skill folder. Returns the skill (when its `SKILL.md`
/// is loadable) and the warnings accumulated along the way — a payload that
/// fails never fails the skill.
fn load_skill_folder(folder: &Path, id: &str) -> (Option<SkillDefinition>, Vec<String>) {
    let mut warnings = Vec::new();
    let skill_md = folder.join("SKILL.md");
    let Ok(raw) = std::fs::read_to_string(&skill_md) else {
        warnings.push(format!("skill `{id}` has no readable SKILL.md; skipped"));
        return (None, warnings);
    };
    let (fields, body) = match parse_frontmatter(&raw) {
        Ok(parts) => parts,
        Err(problem) => {
            warnings.push(format!("skill `{id}`: {problem}; skipped"));
            return (None, warnings);
        }
    };
    let Some(name) = non_blank_field(&fields, "name") else {
        warnings.push(format!(
            "skill `{id}`: the frontmatter needs a non-blank `name`; skipped"
        ));
        return (None, warnings);
    };
    let Some(description) = non_blank_field(&fields, "description") else {
        warnings.push(format!(
            "skill `{id}`: the frontmatter needs a non-blank `description` (the line the agent's skill catalog prints); skipped"
        ));
        return (None, warnings);
    };
    if name.chars().count() > MAX_NAME_CHARS {
        warnings.push(format!(
            "skill `{id}`: `name` is longer than {MAX_NAME_CHARS} characters; skipped"
        ));
        return (None, warnings);
    }
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        warnings.push(format!(
            "skill `{id}`: `description` is longer than {MAX_DESCRIPTION_CHARS} characters; skipped"
        ));
        return (None, warnings);
    }
    let body = body.trim().to_string();
    if body.is_empty() {
        warnings.push(format!(
            "skill `{id}`: the guidance body under the frontmatter is empty; skipped"
        ));
        return (None, warnings);
    }
    if body.chars().count() > MAX_BODY_CHARS {
        warnings.push(format!(
            "skill `{id}`: the guidance body is longer than {MAX_BODY_CHARS} characters; skipped (split the skill instead of truncating)"
        ));
        return (None, warnings);
    }
    let ecosystems = fields
        .get("ecosystems")
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|hint| !hint.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let payloads = load_skill_payloads(folder, id, &mut warnings);

    (
        Some(SkillDefinition {
            id: id.to_string(),
            name,
            description,
            ecosystems,
            body,
            payloads,
        }),
        warnings,
    )
}
