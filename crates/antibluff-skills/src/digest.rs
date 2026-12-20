use crate::catalog::SkillDefinition;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// sha256 over the content that reaches the pipeline: frontmatter, body, the
/// parsed payloads (canonical JSON — the maps are BTreeMaps), and the rule
/// files' bytes. Deterministic across machines and loads; empty for an empty
/// catalog so callers can treat "no skills" as "no key component".
#[must_use]
pub(crate) fn compute_digest(skills: &BTreeMap<String, SkillDefinition>) -> String {
    if skills.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    for skill in skills.values() {
        hasher.update(skill.id.as_bytes());
        hasher.update([0]);
        hasher.update(skill.name.as_bytes());
        hasher.update([0]);
        hasher.update(skill.description.as_bytes());
        hasher.update([0]);
        hasher.update(skill.ecosystems.join(",").as_bytes());
        hasher.update([0]);
        hasher.update(skill.body.as_bytes());
        hasher.update([0]);
        let questions = serde_json::to_string(&skill.payloads.jev_questions).unwrap_or_default();
        hasher.update(questions.as_bytes());
        hasher.update([0]);
        let context = serde_json::to_string(&skill.payloads.context).unwrap_or_default();
        hasher.update(context.as_bytes());
        hasher.update([0]);
        for file in &skill.payloads.yara_rule_files {
            let bytes = std::fs::read(file).unwrap_or_default();
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}
