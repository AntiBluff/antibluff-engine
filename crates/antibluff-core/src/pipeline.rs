use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStage {
    Queued,
    Fetching,
    CveLookup,
    StaticAnalysis,
    BinaryReversing,
    LlmAudit,
    Completed,
    Failed,
}

impl ScanStage {
    pub fn default_progress_pct(&self) -> u8 {
        match self {
            ScanStage::Queued => 0,
            ScanStage::Fetching => 10,
            ScanStage::CveLookup => 30,
            ScanStage::StaticAnalysis => 60,
            ScanStage::BinaryReversing => 80,
            ScanStage::LlmAudit => 92,
            ScanStage::Completed => 100,
            ScanStage::Failed => 100,
        }
    }
}

impl fmt::Display for ScanStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            ScanStage::Queued => "queued",
            ScanStage::Fetching => "fetching",
            ScanStage::CveLookup => "cve_lookup",
            ScanStage::StaticAnalysis => "static_analysis",
            ScanStage::BinaryReversing => "binary_reversing",
            ScanStage::LlmAudit => "llm_audit",
            ScanStage::Completed => "completed",
            ScanStage::Failed => "failed",
        };
        write!(f, "{}", label)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    #[serde(default = "default_true")]
    pub enable_cve: bool,
    #[serde(default = "default_true")]
    pub enable_static: bool,
    #[serde(default = "default_true")]
    pub enable_binary: bool,
    #[serde(default = "default_true")]
    pub enable_ghidra: bool,
    #[serde(default = "default_true")]
    pub enable_llm: bool,
    /// Fetch the registry's metadata document for on-device targets (a few KB of JSON, never
    /// the artifact) so provenance signals survive the switch from registry download to local
    /// scan. Ignored for registry targets, which always carry their metadata.
    #[serde(default = "default_true")]
    pub enable_registry_metadata: bool,
    #[serde(default)]
    pub force_refresh: bool,
    #[serde(default = "default_true")]
    pub block_on_suspicious: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            enable_cve: true,
            enable_static: true,
            enable_binary: true,
            enable_ghidra: true,
            enable_llm: true,
            enable_registry_metadata: true,
            force_refresh: false,
            block_on_suspicious: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgressUpdate {
    pub stage: ScanStage,
    pub progress_pct: u8,
    pub message: String,
    pub current_item: Option<String>,
    pub partial_findings_count: usize,
}

pub type ScanProgressCallback = Arc<dyn Fn(ScanProgressUpdate) + Send + Sync>;
