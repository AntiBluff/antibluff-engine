//! What Jev is asked about one piece of code, and the state the questions refer to.
//!
//! Jev (TypeSafe System One) returns a probability per question and no text. One request holds
//! the package facts, one part of a slice or file, and all questions. The default wording, the
//! default field names and their order are the ones every measurement was made with; a change
//! here changes the answers and has to be measured again.

mod catalog;
mod request;
mod resolve;

pub use catalog::{Question, BROAD, MAX_PARTS, PART_CHARS, PART_OVERLAP, QUESTIONS};
pub use request::{
    build_request, code_parts, parts_to_send, AuditUnit, JevRequest, PackageState, QuestionSet,
    SliceState,
};
pub use resolve::{default_questions, resolve_questions, JevQuestionArrangement, ResolvedQuestion};
