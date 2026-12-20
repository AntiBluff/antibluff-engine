//! Severity, confidence, threat-category, and detection-engine enums.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(&self) -> u32 {
        match self {
            Severity::Info => 2,
            Severity::Low => 8,
            Severity::Medium => 18,
            Severity::High => 35,
            Severity::Critical => 60,
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Info | Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Confidence::Low => write!(f, "LOW"),
            Confidence::Medium => write!(f, "MEDIUM"),
            Confidence::High => write!(f, "HIGH"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    RemoteControlC2,
    ReverseShell,
    CredentialExfiltration,
    InstallHookExecution,
    BackdoorObfuscation,
    Persistence,
    PrivilegeEscalation,
    KnownCve,
    MaliciousAdvisory,
    ZeroDayVulnerability,
    SuspiciousBinaryCapability,
    DangerousPermission,
    /// Registry provenance anomaly (new package, publisher change, behaviour introduced since the previous release)
    SupplyChainProvenance,
}

impl fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ThreatCategory::RemoteControlC2 => "remote_control_c2",
            ThreatCategory::ReverseShell => "reverse_shell",
            ThreatCategory::CredentialExfiltration => "credential_exfiltration",
            ThreatCategory::InstallHookExecution => "install_hook_execution",
            ThreatCategory::BackdoorObfuscation => "backdoor_obfuscation",
            ThreatCategory::Persistence => "persistence",
            ThreatCategory::PrivilegeEscalation => "privilege_escalation",
            ThreatCategory::KnownCve => "known_cve",
            ThreatCategory::MaliciousAdvisory => "malicious_advisory",
            ThreatCategory::ZeroDayVulnerability => "zero_day_vulnerability",
            ThreatCategory::SuspiciousBinaryCapability => "suspicious_binary_capability",
            ThreatCategory::DangerousPermission => "dangerous_permission",
            ThreatCategory::SupplyChainProvenance => "supply_chain_provenance",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionEngine {
    OsvCve,
    YaraSignature,
    Deobfuscator,
    AstTaint,
    ManifestAudit,
    GoblinBinary,
    GhidraDecompiler,
    LlmSemanticAuditor,
}

impl fmt::Display for DetectionEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            DetectionEngine::OsvCve => "osv-cve",
            DetectionEngine::YaraSignature => "yara-x",
            DetectionEngine::Deobfuscator => "deobfuscator",
            DetectionEngine::AstTaint => "tree-sitter-taint",
            DetectionEngine::ManifestAudit => "manifest-audit",
            DetectionEngine::GoblinBinary => "goblin-binary",
            DetectionEngine::GhidraDecompiler => "ghidra-headless",
            DetectionEngine::LlmSemanticAuditor => "llm-semantic-auditor",
        };
        write!(f, "{}", s)
    }
}
