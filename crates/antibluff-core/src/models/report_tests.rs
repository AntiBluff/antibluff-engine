//! Tests for the report's usage record: serde back-compatibility and the spend algebra.

use super::*;
use std::collections::BTreeMap;

fn sample_report() -> ScanReport {
    ScanReport {
        scanned_at: chrono::Utc::now(),
        target: TargetSpec::parse("npm:left-pad@1.3.0").unwrap(),
        resolved_name: "left-pad".to_string(),
        resolved_version: "1.3.0".to_string(),
        archive_sha256: "abc".to_string(),
        files_scanned: 3,
        risk_score: 0,
        verdict: RiskVerdict::Clean,
        findings: vec![],
        binaries: vec![],
        suspicious_slices_analyzed: 0,
        llm_auditor_used: false,
        llm_provider: None,
        engine_version: "0.1.0+src.test".to_string(),
        cache_hit: false,
        timings: BTreeMap::new(),
        cve_targets: vec![],
        trusted_provider: None,
        usage: Some(ScanUsage {
            jev: Some(ModelUsage::from_spend(
                "sarvam-prism",
                TokenSpend {
                    requests: 4,
                    input_tokens: 1_000,
                    output_tokens: 200,
                },
            )),
            llm: None,
            agent: None,
            cpu_ms: 512,
            wall_ms: 900,
        }),
        suppressions: vec![],
    }
}

#[test]
fn usage_roundtrips_through_json() {
    let report = sample_report();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["usage"]["jev"]["model"], "sarvam-prism",
        "the jev spend is labelled with its model"
    );
    assert_eq!(json["usage"]["jev"]["input_tokens"], 1_000);
    assert_eq!(json["usage"]["cpu_ms"], 512);
    let back: ScanReport = serde_json::from_value(json).unwrap();
    assert_eq!(back.usage, report.usage);
}

#[test]
fn reports_written_before_usage_deserialize_with_none() {
    let mut json = serde_json::to_value(sample_report()).unwrap();
    // A report persisted by an engine that predates the usage record has no `usage` key.
    json.as_object_mut().unwrap().remove("usage");
    let back: ScanReport = serde_json::from_value(json).unwrap();
    assert_eq!(back.usage, None);
}

#[test]
fn a_scan_with_no_model_spend_omits_the_model_fields() {
    let mut report = sample_report();
    report.usage = Some(ScanUsage {
        jev: None,
        llm: None,
        agent: None,
        cpu_ms: 10,
        wall_ms: 20,
    });
    let json = serde_json::to_value(&report).unwrap();
    let usage = &json["usage"];
    assert!(usage.get("jev").is_none(), "None spends are not serialized");
    assert!(usage.get("llm").is_none());
    assert!(usage.get("agent").is_none());
    assert_eq!(usage["cpu_ms"], 10);
}

#[test]
fn token_spend_adds_field_by_field() {
    let a = TokenSpend {
        requests: 2,
        input_tokens: 100,
        output_tokens: 20,
    };
    let b = TokenSpend {
        requests: 3,
        input_tokens: 50,
        output_tokens: 0,
    };
    assert_eq!(
        a + b,
        TokenSpend {
            requests: 5,
            input_tokens: 150,
            output_tokens: 20,
        }
    );
}

#[test]
fn model_usage_labels_a_spend() {
    let usage = ModelUsage::from_spend(
        "deepseekv4.1-flash-1017",
        TokenSpend {
            requests: 1,
            input_tokens: 10,
            output_tokens: 2,
        },
    );
    assert_eq!(usage.model, "deepseekv4.1-flash-1017");
    assert_eq!(usage.requests, 1);
    assert_eq!(usage.input_tokens, 10);
    assert_eq!(usage.output_tokens, 2);
}
