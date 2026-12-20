//! Unit tests for the generative auditor, slice vetoes, project context, configs, and agent.

mod agent_tests;
mod context_tests;
mod jev_config_tests;
mod llm_config_tests;
mod veto_tests;

use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

fn slice(id: &str, file: &str, start: usize, end: usize, vector: bool) -> SuspiciousSlice {
    SuspiciousSlice {
        id: id.to_string(),
        file_path: file.to_string(),
        language: "javascript".into(),
        trigger_reason: "t".into(),
        sources: vec![if vector {
            "vector_sim:X(a, anchor=b, sim=0.6)".into()
        } else {
            "process.env".into()
        }],
        sinks: vec!["fetch".into()],
        start_line: start,
        end_line: end,
        code: String::new(),
    }
}

fn finding(rule: &str, file: &str, start: usize, end: usize, sev: Severity) -> Finding {
    Finding {
        rule_id: rule.into(),
        title: "t".into(),
        description: String::new(),
        severity: sev,
        confidence: Confidence::High,
        category: ThreatCategory::CredentialExfiltration,
        engine: DetectionEngine::AstTaint,
        file_path: Some(file.into()),
        file_kind: None,
        start_line: Some(start),
        end_line: Some(end),
        evidence_snippet: None,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: None,
    }
}
