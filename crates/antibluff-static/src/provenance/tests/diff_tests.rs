//! Tests for release-diff surgical injection, large releases, and credential handling.

use super::{artifact, days_ago, strong};
use crate::provenance::{analyze_release_diff, suppress_long_standing, UNCHANGED_CREDENTIAL_MARK};
use antibluff_core::{Confidence, Severity, ThreatCategory};
use chrono::{Duration, Utc};
use serde_json::Value;

#[test]
fn surgical_injection_corroborates_and_longstanding_hook_is_suppressed() {
    let now = Utc::now();
    let mut files: Vec<(String, String)> = (0..60)
        .map(|i| (format!("package/lib/mod{}.js", i), format!("sha{}", i)))
        .collect();
    files.push(("package/lib/downloads.js".into(), "old".into()));
    files.push(("package/scripts/install.js".into(), "hook".into()));
    let prev_files: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let prev = artifact("lib", "1.4.0", &prev_files, &[]);

    let mut cur_files = files.clone();
    cur_files
        .iter_mut()
        .find(|(p, _)| p.ends_with("downloads.js"))
        .unwrap()
        .1 = "injected".into();
    let cur_refs: Vec<(&str, &str)> = cur_files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let cur = artifact(
        "lib",
        "1.4.1",
        &cur_refs,
        &[
            ("previous_version", Value::String("1.4.0".into())),
            (
                "previous_published_at",
                Value::String((now - Duration::days(120)).to_rfc3339()),
            ),
            ("version_count", Value::from(30u64)),
        ],
    );

    let hook_prev = strong(
        "AST-INSTALL-EXEC-001",
        "Install Hook Downloader",
        "package/scripts/install.js",
    );
    let prev_findings = vec![hook_prev.clone()];
    let mut cur_findings = vec![
        hook_prev,
        strong(
            "AST-TAINT-RCE-001",
            "Detached Launcher",
            "package/lib/downloads.js",
        ),
    ];
    let out = analyze_release_diff(&cur, &prev, &mut cur_findings, &prev_findings, now);
    assert_eq!(out.modified_files, 1);
    assert_eq!(out.findings.len(), 1, "{:?}", out.findings);
    assert_eq!(out.findings[0].rule_id, "PROVENANCE-NEW-INDICATOR-001");
    assert_eq!(out.findings[0].severity, Severity::High);
    assert_eq!(out.findings[0].confidence, Confidence::High);
    assert_eq!(out.suppressed, 1);
    assert_eq!(cur_findings[0].confidence, Confidence::Low);
    assert_eq!(cur_findings[1].confidence, Confidence::High);

    let cur_young = artifact(
        "lib",
        "1.4.1",
        &cur_refs,
        &[
            ("previous_version", Value::String("1.4.0".into())),
            (
                "previous_published_at",
                Value::String((now - Duration::days(3)).to_rfc3339()),
            ),
            ("version_count", Value::from(30u64)),
        ],
    );
    let mut cur_findings2 = vec![strong(
        "AST-INSTALL-EXEC-001",
        "Install Hook Downloader",
        "package/scripts/install.js",
    )];
    let out2 = analyze_release_diff(&cur_young, &prev, &mut cur_findings2, &prev_findings, now);
    assert_eq!(out2.suppressed, 0);
    assert_eq!(cur_findings2[0].confidence, Confidence::High);
}

#[test]
fn normal_large_release_is_only_context() {
    let now = Utc::now();
    let prev_files: Vec<(String, String)> = (0..40)
        .map(|i| (format!("package/src/{}.js", i), format!("a{}", i)))
        .collect();
    let cur_files: Vec<(String, String)> = (0..40)
        .map(|i| (format!("package/src/{}.js", i), format!("b{}", i)))
        .collect();
    let pr: Vec<(&str, &str)> = prev_files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let cr: Vec<(&str, &str)> = cur_files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let prev = artifact("big", "2.0.0", &pr, &[]);
    let cur = artifact(
        "big",
        "3.0.0",
        &cr,
        &[("previous_version", Value::String("2.0.0".into()))],
    );
    let mut cur_findings = vec![strong(
        "AST-TAINT-RCE-001",
        "Shell Exec",
        "package/src/7.js",
    )];
    let out = analyze_release_diff(&cur, &prev, &mut cur_findings, &[], now);
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].severity, Severity::Medium);
    assert_eq!(out.suppressed, 0);
}

#[test]
fn credential_findings_are_never_long_standing() {
    let history = [("version_count", serde_json::json!(40))];
    let files = [("package/lib/run.js", "same")];
    let current = artifact("tool", "2.1.0", &files, &history);
    let reference = artifact("tool", "2.0.0", &files, &history);
    let mut exfil = strong(
        "AST-TAINT-EXFIL-001",
        "Secret flowing to network",
        "package/lib/run.js",
    );
    exfil.category = ThreatCategory::CredentialExfiltration;
    let reference_findings = vec![exfil.clone()];
    let mut findings = vec![exfil];
    assert_eq!(
        suppress_long_standing(
            &current,
            &reference,
            Some(days_ago(400)),
            &mut findings,
            &reference_findings,
            Utc::now(),
        ),
        0
    );
    assert_eq!(findings[0].confidence, Confidence::High);
    assert!(findings[0].description.contains(UNCHANGED_CREDENTIAL_MARK));

    let changed = artifact(
        "tool",
        "2.1.0",
        &[("package/lib/run.js", "different")],
        &history,
    );
    let mut exfil = strong(
        "AST-TAINT-EXFIL-001",
        "Secret flowing to network",
        "package/lib/run.js",
    );
    exfil.category = ThreatCategory::CredentialExfiltration;
    let mut findings = vec![exfil];
    suppress_long_standing(
        &changed,
        &reference,
        Some(days_ago(400)),
        &mut findings,
        &reference_findings,
        Utc::now(),
    );
    assert!(!findings[0].description.contains(UNCHANGED_CREDENTIAL_MARK));
}
