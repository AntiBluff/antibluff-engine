//! antibluff-skills: user-authored detection skills the scanner can consult.
//!
//! A detection skill is a folder the operator writes under a skills directory:
//!
//! ```text
//! <skills-dir>/<skill-id>/
//!   SKILL.md          required — frontmatter + markdown guidance for the agentic auditor
//!   questions.json    optional — custom Jev questions, keyed by the title they
//!                     are asked under (same shape as the engine's
//!                     [`JevQuestionTexts`] overrides, see [`SkillQuestionsFile`])
//!   context.json      optional — trust-model / project-type prose overrides
//!   rules/*.yar        optional — static rules in the engine's YARA subset,
//!                     every rule id prefixed `SKILL-<skill-id>-`
//! ```
//!
//! Skills are advisory by construction. This crate only *loads* them; the
//! effects are bounded where they are applied:
//!
//! - the agentic auditor receives a short catalog section and serves bodies
//!   through its `load_skill` tool — untrusted-guidance framing, capped,
//!   never able to override the system-prompt RULES or the `finish` contract;
//! - `questions.json` / `context.json` merge *under* the caller's explicit
//!   overrides ([`SkillCatalog::merged_overrides`]): the caller's wording
//!   wins, the calibrated built-in question ids are never redefined by a
//!   skill, and the decision cuts keep reading the built-in signals only;
//! - `rules/*.yar` files load through the engine's existing external-YARA
//!   path, one file at a time, a parse failure skipping the file rather than
//!   the scan.
//!
//! Nothing here can change verdict merge rules, thresholds, or gates, and no
//! skill ever executes code.
//!
//! The loader is deliberately forgiving, matching the engine's
//! degrade-never-crash model: a missing directory is an empty catalog, a
//! malformed skill or payload is skipped with a human-readable [`SkillCatalog::warnings`]
//! entry, and caps keep one pathological folder from dominating a scan. The
//! [`SkillCatalog::digest`] covers only content that actually reaches the
//! pipeline, so callers can key result caches on it knowing a broken skill
//! never churns them.

mod catalog;
mod digest;
mod loader;
mod parser;
mod payloads;

#[cfg(test)]
mod tests;

pub use catalog::{MergedOverrides, SkillCatalog, SkillDefinition, SkillPayloads};
pub use loader::{load_skills_dir, MAX_BODY_CHARS};
