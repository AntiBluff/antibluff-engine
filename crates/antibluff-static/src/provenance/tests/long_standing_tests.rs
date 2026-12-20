//! Tests for long-standing finding suppression rules.

use super::{artifact, days_ago, strong};
use crate::provenance::{suppress_long_standing, LONG_STANDING_MARK};
use antibluff_core::Confidence;
use chrono::Utc;

#[test]
fn long_standing_needs_an_old_reference_and_an_unchanged_file() {
    let history = [("version_count", serde_json::json!(40))];
    let current = artifact(
        "tool",
        "2.1.0",
        &[
            ("package/lib/run.js", "same"),
            ("package/lib/new.js", "changed-now"),
            ("package/bin/linux-x64/tool.node", "rebuilt-now"),
            ("package/bin/linux-arm64/tool.node", "added-now"),
        ],
        &history,
    );
    let reference = artifact(
        "tool",
        "2.0.0",
        &[
            ("package/lib/run.js", "same"),
            ("package/lib/new.js", "changed-then"),
            ("package/bin/linux-x64/tool.node", "rebuilt-then"),
        ],
        &history,
    );
    let exec = |path: &str| strong("AST-TAINT-RCE-001", "Payload flowing to execution", path);
    let packed = |path: &str| strong("BIN-PACKED-001", "Packed native binary section", path);
    let reference_findings = vec![
        exec("package/lib/run.js"),
        exec("package/lib/new.js"),
        packed("package/bin/linux-x64/tool.node"),
    ];
    let fresh = || {
        vec![
            exec("package/lib/run.js"),
            exec("package/lib/new.js"),
            packed("package/bin/linux-x64/tool.node"),
            packed("package/bin/linux-arm64/tool.node"),
            strong(
                "BIN-STR-001",
                "Suspicious strings",
                "package/bin/linux-arm64/tool.node",
            ),
        ]
    };

    let mut findings = fresh();
    let lowered = suppress_long_standing(
        &current,
        &reference,
        Some(days_ago(60)),
        &mut findings,
        &reference_findings,
        Utc::now(),
    );
    let confidence: Vec<Confidence> = findings.iter().map(|f| f.confidence).collect();
    assert_eq!(lowered, 3);
    assert_eq!(confidence[0], Confidence::Low);
    assert_eq!(confidence[1], Confidence::High);
    assert_eq!(confidence[2], Confidence::Low);
    assert_eq!(confidence[3], Confidence::Low);
    assert_eq!(confidence[4], Confidence::High);
    assert!(findings[0].description.contains(LONG_STANDING_MARK));

    let mut findings = fresh();
    assert_eq!(
        suppress_long_standing(
            &current,
            &reference,
            Some(days_ago(7)),
            &mut findings,
            &reference_findings,
            Utc::now(),
        ),
        0
    );

    let young = artifact(
        "tool",
        "2.1.0",
        &[("package/lib/run.js", "same")],
        &[("version_count", serde_json::json!(2))],
    );
    let mut findings = fresh();
    assert_eq!(
        suppress_long_standing(
            &young,
            &reference,
            Some(days_ago(60)),
            &mut findings,
            &reference_findings,
            Utc::now(),
        ),
        0
    );
}
