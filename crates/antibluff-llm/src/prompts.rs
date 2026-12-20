//! Every prompt text the Stage-4 auditors send, as named defaults with an
//! override model on top.
//!
//! The defaults are the texts the engine was measured and calibrated with:
//! the Jev decision cuts, the corroboration thresholds and the parity fixtures
//! all assume them byte-for-byte. An override therefore changes behaviour and
//! has to be measured again — the desktop app's prompt manager shows that
//! warning next to the fields it lets you edit. An override that is empty or
//! blank is treated as absent, so a cleared field always means "the default".
//!
//! Nothing here reads a file or an environment variable: the app resolves its
//! own settings into these types and hands them to [`crate::LlmConfig`] and
//! [`crate::jev::JevConfig`].

mod context;
mod defaults;
mod overrides;

#[cfg(test)]
mod tests;

pub use context::{default_trust_model, trust_model_key, PROJECT_TYPES, TRUST_MODELS};
pub use defaults::{
    DEFAULT_AGENT_SYSTEM_PROMPT, DEFAULT_CONTEXT_BLOCK_TEMPLATE, DEFAULT_JEV_CHAT_SYSTEM_PROMPT,
    DEFAULT_LLM_SLICE_TEMPLATE, DEFAULT_LLM_SYSTEM_PROMPT, DEFAULT_LLM_USER_HEADER_TEMPLATE,
};
pub use overrides::{
    non_blank, ContextTextOverrides, JevQuestionOverrides, JevQuestionTexts, LlmPromptTexts,
    ProjectTypeTexts,
};

/// One question's definition, as the chat protocol's system prompt renders it:
/// the title the answer must be keyed under, the instructions, and the
/// yes/no criteria — the same [`ResolvedQuestion`](crate::jev::questions::ResolvedQuestion)
/// wording the SystemOne request carries in its `questions` object.
pub(crate) fn render_chat_question(q: &crate::jev::questions::ResolvedQuestion) -> String {
    format!(
        "Question: {title}\nInstructions: {instructions}\nYes means: {yes}\nNo means: {no}\n\n",
        title = q.id,
        instructions = q.instructions,
        yes = q.yes,
        no = q.no,
    )
}

/// Replace every `{name}` in `template` with its value. Unknown names stay
/// literal, so a typo is visible in the rendered prompt instead of silently
/// disappearing.
pub fn render_template(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            break; // an unterminated `{` stays literal
        };
        let name = &after[..close];
        match vars.iter().find(|(key, _)| *key == name) {
            Some((_, value)) => {
                out.push_str(&rest[..open]);
                out.push_str(value);
            }
            None => out.push_str(&rest[..open + 1 + close + 1]),
        }
        rest = &rest[open + 1 + close + 1..];
    }
    out.push_str(rest);
    out
}
