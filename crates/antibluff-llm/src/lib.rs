//! antibluff-llm: the generative semantic auditor and the Jev probability client.
//!
//! `lib.rs` remains the crate-root re-export shim; the auditor and slice machinery
//! live in `llm/`.

pub mod agent;
pub mod jev;
pub mod prompts;

mod auditor;
mod slices;

pub use agent::{
    AgentAuditOutcome, AgentAuditor, AgentConfig, AgentContext, AgentFinish, AgentReportedFinding,
    AgentSkillEntry, AgentSkills, AgentToolset, AgentVerdict,
};
pub use auditor::{LlmAuditOutcome, LlmAuditor, LlmConfig, SliceVerdictSummary};
pub use slices::ProjectContext;
pub use slices::{
    all_hosts_bind_to_declared, apply_benign_vetoes, build_project_context, declared_vendor_url,
    finding_linked_to_slice, rank_slices_for_audit,
};

#[cfg(test)]
mod tests;
