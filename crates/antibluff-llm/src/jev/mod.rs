//! Jev audit: many small yes/no requests instead of one generative request per package.
//!
//! The engine calls [`JevAuditor::audit_units`] once per round. Round 1 is the package's
//! suspicious slices with sampled files put back whole. Round 2, for a package whose slices
//! were all cleared or that has none, is the code files no slice showed. Each unit is split
//! into parts, each part is one request, and `decide` turns its answers into a verdict.
//!
//! A request that fails is never read as benign: its unit is uncertain.

mod chat;
mod client;
pub mod decide;
pub mod questions;
mod round;

pub use client::{JevConfig, JevProtocol};
pub use decide::{Answers, Decision, Outcome};
pub use questions::{AuditUnit, PackageState};

use antibluff_core::Finding;
use client::JevClient;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct UnitVerdict {
    pub outcome: Outcome,
    pub parts: usize,
    pub parts_sent: usize,
    pub failed_requests: usize,
    /// Highest answer to the broad question over the parts that were answered.
    pub max_broad: Option<f64>,
    /// Highest answer to any behaviour question over the parts that were answered.
    pub max_behaviour: Option<f64>,
    /// For a unit that is not benign: the part with the highest broad answer (the first part
    /// when nothing was answered), so it can be handed to another auditor.
    pub suspect_code: Option<String>,
}

#[derive(Debug, Default)]
pub struct RoundResult {
    /// One verdict per unit, in the order the units were given.
    pub verdicts: Vec<UnitVerdict>,
    pub findings: Vec<Finding>,
    pub requests: u64,
    pub failed_requests: u64,
    pub cache_hits: u64,
    /// Prompt/input tokens the API reported for the requests it answered. Live spend only:
    /// answers served from the replay cache cost nothing and add nothing.
    pub input_tokens: u64,
    /// Completion/output tokens the API reported for the same answered requests.
    pub output_tokens: u64,
    pub first_error: Option<String>,
}

impl RoundResult {
    /// Malicious if any unit is, uncertain if any is, benign if all are or there are none.
    pub fn outcome(&self) -> Outcome {
        Outcome::combine(self.verdicts.iter().map(|v| v.outcome))
    }

    pub fn count(&self, outcome: Outcome) -> usize {
        self.verdicts
            .iter()
            .filter(|v| v.outcome == outcome)
            .count()
    }
}

pub struct JevAuditor {
    client: JevClient,
}

impl JevAuditor {
    pub fn new(config: JevConfig) -> Self {
        Self::with_cache_dir(config, &antibluff_core::default_cache_dir())
    }

    /// Keep the replay cache under `cache_dir` instead of the default cache directory.
    pub fn with_cache_dir(config: JevConfig, cache_dir: &Path) -> Self {
        Self {
            client: JevClient::new(config, cache_dir),
        }
    }

    pub fn set_cache_dir(&self, dir: &Path) {
        self.client.set_cache_dir(dir);
    }

    pub fn is_enabled(&self) -> bool {
        self.client.config.enabled
    }

    pub fn config(&self) -> &JevConfig {
        &self.client.config
    }
}
