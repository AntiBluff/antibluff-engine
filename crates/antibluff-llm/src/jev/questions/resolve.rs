//! Question set resolution: arrangement order, renames, custom questions, and wording overrides.

use super::catalog::QUESTIONS;
use crate::prompts::{non_blank, JevQuestionOverrides};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One question with its wording resolved: the calibrated default, or the
/// caller's override where one is set.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedQuestion {
    /// The id the question is asked under — its title on the wire.
    pub id: String,
    /// The built-in id this question's answer feeds when it arrives: the
    /// decision logic (see `decide`) maps built-in ids to classifications.
    /// A question asked under its own built-in id maps to itself; one asked
    /// under a changed title maps to the built-in it came from; a custom
    /// question maps to nothing and is recorded only.
    pub maps_to: Option<&'static str>,
    pub instructions: String,
    pub yes: String,
    pub no: String,
}

/// How the app arranges the question set beyond rewording it. Everything
/// empty means the calibrated set exactly as it ships: catalog order, all
/// questions on. `Serialize`/`Deserialize` support the merged arrangement a
/// detection skill catalog produces (see `antibluff-skills`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct JevQuestionArrangement {
    /// The ids the questions are asked under, in order. Empty = the catalog
    /// order. An id that is not a built-in id is either a renamed built-in or
    /// a custom question; its wording (and, for a rename, the built-in it
    /// feeds) comes from the overrides map.
    pub order: Vec<String>,
    /// Ids kept in the order list but not sent.
    pub disabled: BTreeSet<String>,
}

/// Resolve the question set: the arrangement decides which questions exist
/// and in what order; the overrides supply the wording (a blank field keeps
/// the built-in default); disabled ids are dropped, duplicates and unknown
/// ids without wording are skipped. A custom question needs all three texts.
pub fn resolve_questions(
    overrides: &JevQuestionOverrides,
    arrangement: &JevQuestionArrangement,
) -> Vec<ResolvedQuestion> {
    let order: Vec<&str> = if arrangement.order.is_empty() {
        QUESTIONS.iter().map(|q| q.id).collect()
    } else {
        arrangement.order.iter().map(|id| id.trim()).collect()
    };

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for id in order {
        if id.is_empty() || !seen.insert(id) || arrangement.disabled.contains(id) {
            continue;
        }
        let texts = overrides.get(id);
        if let Some(question) = QUESTIONS.iter().find(|q| q.id == id) {
            let resolve = |value: Option<&String>, default: &'static str| {
                non_blank(value).unwrap_or(default).to_string()
            };
            out.push(ResolvedQuestion {
                id: id.to_string(),
                maps_to: Some(question.id),
                instructions: resolve(
                    texts.and_then(|t| t.instructions.as_ref()),
                    question.instructions,
                ),
                yes: resolve(texts.and_then(|t| t.yes.as_ref()), question.yes),
                no: resolve(texts.and_then(|t| t.no.as_ref()), question.no),
            });
            continue;
        }
        let Some(texts) = texts else {
            tracing::warn!("Jev question `{id}` has no wording in the prompt settings; skipped");
            continue;
        };
        let maps_to = texts
            .maps_to
            .as_deref()
            .and_then(|mapped| QUESTIONS.iter().find(|q| q.id == mapped));
        match maps_to {
            Some(question) => {
                let resolve = |value: &Option<String>, default: &'static str| {
                    non_blank(value.as_ref()).unwrap_or(default).to_string()
                };
                out.push(ResolvedQuestion {
                    id: id.to_string(),
                    maps_to: Some(question.id),
                    instructions: resolve(&texts.instructions, question.instructions),
                    yes: resolve(&texts.yes, question.yes),
                    no: resolve(&texts.no, question.no),
                });
            }
            None => {
                let (Some(instructions), Some(yes), Some(no)) = (
                    non_blank(texts.instructions.as_ref()),
                    non_blank(texts.yes.as_ref()),
                    non_blank(texts.no.as_ref()),
                ) else {
                    tracing::warn!(
                        "custom Jev question `{id}` needs instructions and both criteria; skipped"
                    );
                    continue;
                };
                out.push(ResolvedQuestion {
                    id: id.to_string(),
                    maps_to: None,
                    instructions: instructions.to_string(),
                    yes: yes.to_string(),
                    no: no.to_string(),
                });
            }
        }
    }
    out
}

/// All questions at their calibrated default wording, in catalog order.
pub fn default_questions() -> Vec<ResolvedQuestion> {
    resolve_questions(&BTreeMap::new(), &JevQuestionArrangement::default())
}
