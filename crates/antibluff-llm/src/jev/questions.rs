//! What Jev is asked about one piece of code, and the state the questions refer to.
//!
//! Jev (TypeSafe System One) returns a probability per question and no text. One request holds
//! the package facts, one part of a slice or file, and all questions. The default wording, the
//! default field names and their order are the ones every measurement was made with; a change
//! here changes the answers and has to be measured again.

mod catalog;
mod request;
mod resolve;
mod tokens;

pub use catalog::{Question, BROAD, MAX_PARTS, PART_CHARS, PART_OVERLAP, QUESTIONS};
pub use request::{
    build_request, build_request_for_code, code_parts, code_parts_with_limit, parts_to_send,
    parts_to_send_with_limit, AuditUnit, JevRequest, PackageState, QuestionSet, SliceState,
};
pub use resolve::{default_questions, resolve_questions, JevQuestionArrangement, ResolvedQuestion};
pub use tokens::{
    code_parts_with_token_budget, estimate_request_overhead_tokens, estimate_token_count,
    DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS,
};
