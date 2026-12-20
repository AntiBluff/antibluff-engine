use super::super::*;
use super::write_artifact;
use antibluff_core::{Confidence, Severity};
use serde_json::Value;

#[test]
fn established_release_with_thin_extraction_is_incomplete_not_hollow() {
    let mut art = write_artifact(
        "next",
        "15.3.5",
        &[
            (
                "package/package.json",
                r#"{"name":"next","version":"15.3.5"}"#,
            ),
            ("package/LICENSE", "MIT\n"),
        ],
    );
    art.metadata.insert(
        "dist_unpacked_size".to_string(),
        Value::Number(serde_json::Number::from(20_000_000u64)),
    );
    art.metadata.insert(
        "dist_file_count".to_string(),
        Value::Number(serde_json::Number::from(120u64)),
    );
    art.metadata.insert(
        "version_count".to_string(),
        Value::Number(serde_json::Number::from(180u64)),
    );
    let out = analyze_hollow_or_stealer_package(&art);
    assert!(
        out.findings
            .iter()
            .all(|f| f.rule_id != "MANIFEST-HOLLOW-PKG-001"),
        "no hollow grade for an established release: {:?}",
        out.findings
    );
    let marker = out
        .findings
        .iter()
        .find(|f| f.rule_id == "MANIFEST-EXTRACT-INCOMPLETE-001")
        .expect("the retry marker replaces the hollow grade");
    assert_eq!(
        (marker.severity, marker.confidence),
        (Severity::Low, Confidence::Low)
    );
    let (_, verdict) = antibluff_core::ScanReport::compute_score_and_verdict(&out.findings);
    assert_ne!(
        verdict,
        antibluff_core::RiskVerdict::Suspicious,
        "an incomplete extraction must not grade SUSPICIOUS"
    );
}

#[test]
fn empty_extraction_of_established_release_is_incomplete_not_placeholder() {
    let mut art = write_artifact("typescript", "5.9.3", &[]);
    art.metadata.insert(
        "dist_file_count".to_string(),
        Value::Number(serde_json::Number::from(40u64)),
    );
    let out = analyze_hollow_or_stealer_package(&art);
    assert!(
        out.findings
            .iter()
            .all(|f| f.rule_id != "MANIFEST-HOLLOW-PKG-001"),
        "{:?}",
        out.findings
    );
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id == "MANIFEST-EXTRACT-INCOMPLETE-001"),
        "empty extraction of an established release is marked incomplete"
    );
}

#[test]
fn hollow_placeholder_without_registry_history_still_grades_hollow() {
    let art = write_artifact(
        "epic-internal-utils",
        "1.0.0",
        &[
            (
                "package/package.json",
                r#"{"name":"epic-internal-utils","version":"1.0.0"}"#,
            ),
            ("package/LICENSE", "MIT\n"),
        ],
    );
    let out = analyze_hollow_or_stealer_package(&art);
    assert!(
        out.findings.iter().any(|f| {
            f.rule_id == "MANIFEST-HOLLOW-PKG-001"
                && matches!(f.severity, Severity::High | Severity::Critical)
        }),
        "the genuine placeholder still grades hollow: {:?}",
        out.findings
    );
    assert!(out
        .findings
        .iter()
        .all(|f| f.rule_id != "MANIFEST-EXTRACT-INCOMPLETE-001"));
}

#[test]
fn young_tiny_release_with_declared_content_still_grades_hollow() {
    let mut art = write_artifact(
        "brat-generator",
        "0.0.0-stage",
        &[
            (
                "package/package.json",
                r#"{"name":"brat-generator","version":"0.0.0-stage"}"#,
            ),
            ("package/README.md", "readme\n"),
        ],
    );
    art.metadata.insert(
        "dist_unpacked_size".to_string(),
        Value::Number(serde_json::Number::from(300u64)),
    );
    art.metadata.insert(
        "dist_file_count".to_string(),
        Value::Number(serde_json::Number::from(1u64)),
    );
    art.metadata.insert(
        "version_count".to_string(),
        Value::Number(serde_json::Number::from(1u64)),
    );
    let out = analyze_hollow_or_stealer_package(&art);
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id == "MANIFEST-HOLLOW-PKG-001" && f.severity == Severity::High),
        "a tiny young placeholder stays hollow: {:?}",
        out.findings
    );
}
