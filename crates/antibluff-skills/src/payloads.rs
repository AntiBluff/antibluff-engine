use crate::catalog::SkillPayloads;
use crate::parser::yara_rule_ids;
use antibluff_llm::jev::questions::QUESTIONS;
use antibluff_llm::prompts::{ContextTextOverrides, JevQuestionOverrides};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Largest single `rules/*.yar` file accepted (bytes).
const MAX_RULES_FILE_BYTES: u64 = 1024 * 1024;

/// Load optional structured payloads (`questions.json`, `context.json`,
/// `rules/*.yar`) from a skill folder. A broken payload skips only that
/// payload and appends a warning.
pub(crate) fn load_skill_payloads(
    folder: &Path,
    id: &str,
    warnings: &mut Vec<String>,
) -> SkillPayloads {
    let mut payloads = SkillPayloads::default();

    // questions.json — custom Jev questions. Both shapes are accepted: the
    // document `{"questions": {…}}`, or the bare map itself.
    let questions_path = folder.join("questions.json");
    if questions_path.is_file() {
        match read_questions_file(&questions_path) {
            Ok(questions) => {
                payloads.jev_questions = validated_questions(id, questions, warnings);
            }
            Err(problem) => warnings.push(format!(
                "skill `{id}` questions.json is not a valid question map: {problem}; payload skipped"
            )),
        }
    }

    // context.json — trust-model / project-type prose, the engine's own
    // override shape.
    let context_path = folder.join("context.json");
    if context_path.is_file() {
        match std::fs::read_to_string(&context_path)
            .map_err(|e| e.to_string())
            .and_then(|raw| {
                serde_json::from_str::<ContextTextOverrides>(&raw).map_err(|e| e.to_string())
            }) {
            Ok(context) => payloads.context = context,
            Err(problem) => warnings.push(format!(
                "skill `{id}` context.json is not a valid context override: {problem}; payload skipped"
            )),
        }
    }

    // rules/*.yar — collected in name order, each validated to declare only
    // `SKILL-<id>-*` rule ids.
    let rules_dir = folder.join("rules");
    if rules_dir.is_dir() {
        payloads.yara_rule_files = load_yara_rules(&rules_dir, id, warnings);
    }

    payloads
}

fn load_yara_rules(rules_dir: &Path, id: &str, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut rule_files: Vec<PathBuf> = match std::fs::read_dir(rules_dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yar" | "yara")
                ) && path.is_file()
            })
            .collect(),
        Err(problem) => {
            warnings.push(format!(
                "skill `{id}`: the rules directory cannot be read ({problem}); rule payload skipped"
            ));
            return Vec::new();
        }
    };
    rule_files.sort();
    let required_prefix = format!("skill-{}-", id.to_ascii_lowercase());
    let mut accepted = Vec::new();
    for file in rule_files {
        match std::fs::metadata(&file)
            .map(|meta| meta.len())
            .map_err(|e| e.to_string())
        {
            Ok(size) if size > MAX_RULES_FILE_BYTES => warnings.push(format!(
                "skill `{id}` rule file {} is larger than {} bytes; skipped",
                file.display(),
                MAX_RULES_FILE_BYTES
            )),
            Ok(_) => match std::fs::read_to_string(&file) {
                Ok(source) => {
                    let offender = yara_rule_ids(&source).into_iter().find(|rule_id| {
                        !rule_id.to_ascii_lowercase().starts_with(&required_prefix)
                    });
                    match offender {
                        Some(offender) => warnings.push(format!(
                            "skill `{id}` rule file {} declares rule `{offender}`, which does not carry the required `SKILL-{id}-` id prefix; file skipped",
                            file.display()
                        )),
                        None => accepted.push(file),
                    }
                }
                Err(problem) => warnings.push(format!(
                    "skill `{id}` rule file {} cannot be read ({problem}); skipped",
                    file.display()
                )),
            },
            Err(problem) => warnings.push(format!(
                "skill `{id}` rule file {} cannot be read ({problem}); skipped",
                file.display()
            )),
        }
    }
    accepted
}

/// The ids `questions.json` may carry: either the wrapper
/// `{"questions": {…}}` or the bare map `{"my-question": {…}}`.
fn read_questions_file(path: &Path) -> Result<JevQuestionOverrides, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut value: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let map = match value
        .as_object_mut()
        .and_then(|obj| obj.remove("questions"))
    {
        Some(inner) => inner,
        None => value,
    };
    serde_json::from_value::<JevQuestionOverrides>(map).map_err(|e| e.to_string())
}

/// Validate a skill's question entries: titles the calibrated set already owns
/// are refused (override built-in wording through the caller's prompt
/// settings, not a skill), renames must name a real built-in, and a custom
/// question must be complete enough for the engine to send it.
fn validated_questions(
    id: &str,
    questions: JevQuestionOverrides,
    warnings: &mut Vec<String>,
) -> JevQuestionOverrides {
    let built_ins: BTreeSet<&str> = QUESTIONS.iter().map(|question| question.id).collect();
    let mut out = JevQuestionOverrides::new();
    for (title, texts) in questions {
        let title = title.trim().to_string();
        if title.is_empty() {
            warnings.push(format!(
                "skill `{id}` questions.json has an entry with an empty title; skipped"
            ));
            continue;
        }
        if built_ins.contains(title.as_str()) {
            warnings.push(format!(
                "skill `{id}` question `{title}` collides with a built-in Jev question id; skipped (reword a built-in through the caller's prompt settings, never a skill)"
            ));
            continue;
        }
        if let Some(maps_to) = texts.maps_to.as_deref() {
            if !built_ins.contains(maps_to.trim()) {
                warnings.push(format!(
                    "skill `{id}` question `{title}` maps to `{maps_to}`, which is not a built-in question id; skipped"
                ));
                continue;
            }
        } else {
            let complete = [&texts.instructions, &texts.yes, &texts.no]
                .into_iter()
                .all(|field| field.as_deref().is_some_and(|text| !text.trim().is_empty()));
            if !complete {
                warnings.push(format!(
                    "skill `{id}` question `{title}` is incomplete (a custom question needs `instructions`, `yes`, and `no`); skipped"
                ));
                continue;
            }
        }
        out.insert(title, texts);
    }
    out
}
