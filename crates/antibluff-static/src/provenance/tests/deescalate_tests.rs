//! Tests for established placeholder and phantom-dependency de-escalation.

use super::{artifact, days_ago, strong};
use crate::provenance::deescalate_established_placeholders;
use antibluff_core::{Confidence, DetectionEngine, Ecosystem, Finding};
use chrono::Utc;
use serde_json::Value;

#[test]
fn empty_shell_under_an_established_name_is_lowered() {
    let hollow = || {
        let mut f = strong(
            "MANIFEST-HOLLOW-PKG-001",
            "Hollow npm Stub / Placeholder Package (Zero Code Files)",
            "package/package.json",
        );
        f.engine = DetectionEngine::ManifestAudit;
        f
    };
    let ts = |days: i64| serde_json::json!(days_ago(days).to_rfc3339());
    let run = |meta: &[(&str, Value)], extra: Option<Finding>| {
        let shell = artifact("old-types", "3.0.0", &[("package/package.json", "a")], meta);
        let mut findings = vec![hollow()];
        findings.extend(extra);
        deescalate_established_placeholders(&shell, &mut findings, Utc::now())
    };

    assert_eq!(
        run(
            &[
                ("first_published_at", ts(200)),
                ("version_count", serde_json::json!(5))
            ],
            None
        ),
        1
    );
    assert_eq!(
        run(
            &[
                ("first_published_at", ts(800)),
                ("version_count", serde_json::json!(1))
            ],
            None
        ),
        1
    );
    assert_eq!(
        run(
            &[
                ("first_published_at", ts(365)),
                ("version_count", serde_json::json!(1))
            ],
            None
        ),
        0
    );
    assert_eq!(
        run(
            &[
                ("first_published_at", ts(30)),
                ("version_count", serde_json::json!(9))
            ],
            None
        ),
        0
    );
    assert_eq!(run(&[], None), 0);
    let takeover = strong(
        "PROVENANCE-PUBLISHER-CHANGE-001",
        "Publisher changed",
        "package/package.json",
    );
    assert_eq!(
        run(
            &[
                ("first_published_at", ts(800)),
                ("version_count", serde_json::json!(9))
            ],
            Some(takeover)
        ),
        0
    );
}

#[test]
fn dependency_only_shell_that_gained_a_dependency_stays_flagged() {
    let ts = serde_json::json!(days_ago(900).to_rfc3339());
    let phantom = || {
        let mut f = strong(
            "MANIFEST-NPM-PHANTOM-DEP-001",
            "Hollow Stub Package with 100% Unreferenced Runtime Dependencies",
            "package/package.json",
        );
        f.engine = DetectionEngine::ManifestAudit;
        f
    };
    let dep = |name: &str| antibluff_core::DependencySpec {
        name: name.to_string(),
        version_req: "^1.0.0".to_string(),
        ecosystem: Ecosystem::Npm,
        is_dev: false,
    };
    let mut shell = artifact(
        "meta-pack",
        "4.0.0",
        &[("package/package.json", "a")],
        &[
            ("first_published_at", ts),
            ("version_count", serde_json::json!(12)),
            (
                "previous_dependencies",
                serde_json::json!({"left-pad": "^1.0.0"}),
            ),
        ],
    );

    shell.dependencies = vec![dep("left-pad")];
    let mut findings = vec![phantom()];
    assert_eq!(
        deescalate_established_placeholders(&shell, &mut findings, Utc::now()),
        1
    );

    shell.dependencies = vec![dep("left-pad"), dep("brand-new-loader")];
    let mut findings = vec![phantom()];
    assert_eq!(
        deescalate_established_placeholders(&shell, &mut findings, Utc::now()),
        0
    );
    assert_eq!(findings[0].confidence, Confidence::High);
}
