//! Stage 4 in `agent` mode, end to end against a local stand-in for the tool-calling
//! chat endpoint: conviction, benign clearing (with the hard-invariant exception),
//! the unresolved-loop fallback, the referral gate, plain-text verdicts, and the
//! replay cache.

#[path = "agent_stage/fixtures.rs"]
mod fixtures;
#[path = "agent_stage/harness.rs"]
mod harness;
#[path = "agent_stage/resilience_and_cache.rs"]
mod resilience_and_cache;
#[path = "agent_stage/verdicts.rs"]
mod verdicts;
