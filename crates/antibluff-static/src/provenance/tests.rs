//! Shared test fixtures for provenance and release-diff tests.

mod age_and_paths_tests;
mod deescalate_tests;
mod diff_tests;
mod long_standing_tests;
mod registry_tests;

use antibluff_core::{
    Confidence, DetectionEngine, Ecosystem, ExtractedArtifact, FileKind, Finding, Severity,
    TargetSpec, ThreatCategory,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use std::path::PathBuf;

fn artifact(
    name: &str,
    version: &str,
    files: &[(&str, &str)],
    meta: &[(&str, Value)],
) -> ExtractedArtifact {
    ExtractedArtifact {
        target: TargetSpec {
            raw_input: format!("npm:{}@{}", name, version),
            ecosystem: Ecosystem::Npm,
            name: name.to_string(),
            version: Some(version.to_string()),
            source_url: None,
            local_path: None,
        },
        resolved_name: name.to_string(),
        resolved_version: version.to_string(),
        download_urls: vec![],
        archive_sha256: "x".into(),
        extract_dir: PathBuf::from("/nonexistent"),
        files: files
            .iter()
            .map(|(p, sha)| antibluff_core::ArtifactFile {
                relative_path: (*p).to_string(),
                absolute_path: PathBuf::from(p),
                size_bytes: 1,
                sha256: (*sha).to_string(),
                kind: FileKind::JavaScript,
            })
            .collect(),
        dependencies: vec![],
        metadata: meta
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
    }
}

fn strong(rule: &str, title: &str, path: &str) -> Finding {
    Finding {
        rule_id: rule.into(),
        title: title.into(),
        description: String::new(),
        severity: Severity::High,
        confidence: Confidence::High,
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::AstTaint,
        file_path: Some(path.into()),
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: None,
    }
}

fn days_ago(days: i64) -> DateTime<Utc> {
    Utc::now() - Duration::days(days)
}
