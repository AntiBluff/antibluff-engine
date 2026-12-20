//! The agentic auditor (Stage 4 `agent` mode): a high-recall referral gate in the
//! engine sends every package with even one non-CVE rule firing to a tool-using LLM
//! that adjudicates it. See `docs/06-agent-auditor.md` for the operating point.
//!
//! This module owns the model-facing half: [`AgentConfig`], the OpenAI-compatible
//! tool loop ([`AgentAuditor::audit_package`]), the `finish` contract
//! ([`AgentFinish`]), and the conversion of the model's reported findings into
//! `Finding`s with the same calibration caps the Jev findings carry. The engine owns
//! the tools themselves via [`AgentToolset`].

mod compaction;
mod config;
mod disprover;
mod findings;
mod gates;
mod loop_exec;
mod outcome;
mod runner;
mod skills;
mod transport;
mod types;

#[cfg(test)]
mod tests;

pub use config::AgentConfig;
#[cfg(test)]
pub(crate) use findings::build_agent_findings;
pub use runner::AgentAuditor;
pub use skills::{AgentSkillEntry, AgentSkills};
#[cfg(test)]
pub(crate) use types::{parse_finish_args, parse_finish_from_text};
pub use types::{
    AgentAuditOutcome, AgentContext, AgentFinish, AgentReportedFinding, AgentToolset, AgentVerdict,
};
