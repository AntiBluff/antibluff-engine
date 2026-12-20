//! Configuration and HTTP client for Jev (TypeSafe System One), and the
//! OpenAI-compatible chat protocol the same question set can travel over.

mod config;
mod http;
mod settings;
mod state;

pub use config::{JevConfig, JevProtocol};
pub(crate) use state::{Answered, JevClient};
