use antibluff_llm::agent::{AgentSkillEntry, AgentSkills};
use antibluff_llm::jev::questions::{JevQuestionArrangement, QUESTIONS};
use antibluff_llm::prompts::{ContextTextOverrides, JevQuestionOverrides};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// One loaded detection skill: the guidance the agentic auditor consults plus
/// the payloads that feed the deterministic stages. Always built by
/// [`crate::load_skills_dir`] — never constructed directly.
#[derive(Debug, Clone, PartialEq)]
pub struct SkillDefinition {
    /// The folder the skill was loaded from: lowercase kebab-case, the id
    /// `load_skill` resolves and config keys disable.
    pub id: String,
    /// Frontmatter `name` — the display name.
    pub name: String,
    /// Frontmatter `description` — the one-line "when to use me" the agent's
    /// catalog section prints.
    pub description: String,
    /// Frontmatter `ecosystems` — informational hints for the agent, never a
    /// hard filter.
    pub ecosystems: Vec<String>,
    /// The markdown guidance body after the frontmatter, capped at
    /// [`crate::MAX_BODY_CHARS`] at load time.
    pub body: String,
    /// The structured payloads, each present only when its file parsed.
    pub payloads: SkillPayloads,
}

/// The structured payloads one skill may carry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SkillPayloads {
    /// Custom Jev questions from `questions.json`, keyed by the title they
    /// are asked under. Titles colliding with a built-in question id are
    /// dropped at load time.
    pub jev_questions: JevQuestionOverrides,
    /// Trust-model / project-type prose from `context.json`.
    pub context: ContextTextOverrides,
    /// `rules/*.yar` files in load order (sorted by file name), each
    /// validated to declare only `SKILL-<skill-id>-*` rule ids.
    pub yara_rule_files: Vec<PathBuf>,
}

/// Everything a skills directory produced: the loadable skills, the
/// human-readable problems the surface that configured the directory should
/// show, and the digest callers key caches on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SkillCatalog {
    /// The skills that loaded, keyed by id in folder order (BTreeMap:
    /// deterministic, the same on every machine).
    pub skills: BTreeMap<String, SkillDefinition>,
    /// Loader problems: skipped skills, dropped payloads, refused rule files.
    /// Never fatal — a broken skills folder degrades to what did load.
    pub warnings: Vec<String>,
    /// sha256 over the effective content (frontmatter, body, parsed payloads,
    /// rule-file bytes), empty when no skill loaded. Fold it into any result
    /// cache the skills can move: editing a skill body must invalidate what a
    /// cached report would otherwise keep serving.
    pub digest: String,
}

impl SkillCatalog {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.skills.len()
    }

    /// The model-facing catalog for the agentic auditor: one entry per skill
    /// plus the digest the replay epoch folds in.
    #[must_use]
    pub fn agent_skills(&self) -> AgentSkills {
        AgentSkills::new(
            self.skills.values().map(|skill| AgentSkillEntry {
                id: skill.id.clone(),
                name: skill.name.clone(),
                description: skill.description.clone(),
                ecosystems: skill.ecosystems.clone(),
                body: skill.body.clone(),
            }),
            &self.digest,
        )
    }

    /// Merge the catalog's `questions.json` / `context.json` payloads under
    /// the caller's explicit overrides. The caller wins every collision:
    /// its wording, its arrangement, its disabled ids. Skill entries apply
    /// in id order; a skill question title already present (caller wording or
    /// an earlier skill) is skipped silently — the caller's settings page is
    /// the surface that should show conflicts, not the scan log.
    ///
    /// The returned arrangement is materialized: an empty caller order
    /// becomes the calibrated catalog order with the skill titles appended,
    /// which `resolve_questions` treats identically to the empty order it
    /// replaced.
    #[must_use]
    pub fn merged_overrides(
        &self,
        caller_questions: &JevQuestionOverrides,
        caller_arrangement: &JevQuestionArrangement,
        caller_context: &ContextTextOverrides,
    ) -> MergedOverrides {
        let mut questions = caller_questions.clone();
        let mut order: Vec<String> = if caller_arrangement.order.is_empty() {
            QUESTIONS
                .iter()
                .map(|question| question.id.to_string())
                .collect()
        } else {
            caller_arrangement.order.clone()
        };
        let disabled = caller_arrangement.disabled.clone();
        let mut context = caller_context.clone();

        for skill in self.skills.values() {
            for (title, texts) in &skill.payloads.jev_questions {
                if questions.contains_key(title) || disabled.contains(title) {
                    continue;
                }
                if !order.contains(title) {
                    order.push(title.clone());
                }
                questions.insert(title.clone(), texts.clone());
            }
            for (key, line) in &skill.payloads.context.trust_models {
                if !line.trim().is_empty() {
                    context
                        .trust_models
                        .entry(key.clone())
                        .or_insert_with(|| line.clone());
                }
            }
            for (key, texts) in &skill.payloads.context.project_types {
                context
                    .project_types
                    .entry(key.clone())
                    .or_insert_with(|| texts.clone());
            }
        }

        MergedOverrides {
            questions,
            arrangement: JevQuestionArrangement { order, disabled },
            context,
        }
    }
}

/// The result of [`SkillCatalog::merged_overrides`]: the caller's Jev
/// question set and context prose with the skills' payloads merged in under
/// them, ready to hand to `JevConfig`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MergedOverrides {
    pub questions: JevQuestionOverrides,
    pub arrangement: JevQuestionArrangement,
    pub context: ContextTextOverrides,
}
