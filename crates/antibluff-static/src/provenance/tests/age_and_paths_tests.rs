//! Tests for release-diff gating, path normalization, and package age calculation.

use super::{artifact, strong};
use crate::provenance::release_diff::{is_release_noise_path, normalize_rel_path};
use crate::provenance::{analyze_registry_provenance, release_diff_can_change_report};
use antibluff_core::{Confidence, Severity};
use chrono::{Duration, Utc};
use serde_json::Value;

#[test]
fn release_diff_gate_follows_strong_findings() {
    assert!(!release_diff_can_change_report(&[]));
    let mut weak = strong("YARA-X", "t", "a.js");
    weak.severity = Severity::Medium;
    assert!(!release_diff_can_change_report(&[weak.clone()]));
    weak.severity = Severity::High;
    weak.confidence = Confidence::Low;
    assert!(!release_diff_can_change_report(&[weak.clone()]));
    weak.confidence = Confidence::Medium;
    assert!(release_diff_can_change_report(&[weak]));
}

#[test]
fn path_normalization_strips_archive_roots() {
    assert_eq!(normalize_rel_path("package/lib/a.js"), "lib/a.js");
    assert_eq!(normalize_rel_path("wheel/foo/bar.py"), "foo/bar.py");
    assert_eq!(
        normalize_rel_path("sdist/foo-1.2.3/foo/bar.py"),
        "foo/bar.py"
    );
    assert_eq!(
        normalize_rel_path("wheel/gradio/assets/Index-CNcbDSJ8.js"),
        "gradio/assets/Index.js"
    );
    assert_eq!(
        normalize_rel_path("wheel/gradio/assets/Index-CNcbDSJ8.js.map"),
        "gradio/assets/Index.js.map"
    );
    assert_eq!(
        normalize_rel_path("package/lib/postinstall.js"),
        "lib/postinstall.js"
    );
    assert_eq!(
        normalize_rel_path("wheel/foo_bar-1.2.3.data/scripts/foo-bar"),
        normalize_rel_path("wheel/foo_bar-1.2.4.data/scripts/foo-bar")
    );
    assert!(is_release_noise_path("wheel/foo-1.2.dist-info/RECORD"));
    assert!(!is_release_noise_path("package/lib/index.js"));
}

#[test]
fn young_package_age_is_measured_at_publish_not_at_scan_time() {
    let now = Utc::now();
    let publish = now - Duration::days(120);
    let a = artifact(
        "archived-young",
        "1.0.4",
        &[],
        &[
            (
                "first_published_at",
                Value::String((publish - Duration::days(1)).to_rfc3339()),
            ),
            ("published_at", Value::String(publish.to_rfc3339())),
            ("version_count", Value::from(5u64)),
        ],
    );
    let f = analyze_registry_provenance(&a, &[], now);
    let ids: Vec<&str> = f.iter().map(|x| x.rule_id.as_str()).collect();
    assert!(ids.contains(&"PROVENANCE-NEW-PACKAGE-001"), "{ids:?}");
    assert!(f[0].description.contains("1 day(s) later"));

    let live = artifact(
        "live-young",
        "1.0.0",
        &[],
        &[
            (
                "first_published_at",
                Value::String((now - Duration::days(2)).to_rfc3339()),
            ),
            ("version_count", Value::from(1u64)),
        ],
    );
    let f = analyze_registry_provenance(&live, &[], now);
    assert!(f.iter().any(|x| x.rule_id == "PROVENANCE-NEW-PACKAGE-001"));

    let old = artifact(
        "established",
        "9.1.0",
        &[],
        &[
            (
                "first_published_at",
                Value::String((now - Duration::days(900)).to_rfc3339()),
            ),
            (
                "published_at",
                Value::String((now - Duration::days(300)).to_rfc3339()),
            ),
            ("version_count", Value::from(120u64)),
        ],
    );
    let f = analyze_registry_provenance(&old, &[], now);
    assert!(f.iter().all(|x| x.rule_id != "PROVENANCE-NEW-PACKAGE-001"));

    let corrupt = artifact(
        "corrupt",
        "1.0.0",
        &[],
        &[
            (
                "first_published_at",
                Value::String((now - Duration::days(1)).to_rfc3339()),
            ),
            (
                "published_at",
                Value::String((now - Duration::days(10)).to_rfc3339()),
            ),
        ],
    );
    let f = analyze_registry_provenance(&corrupt, &[], now);
    assert!(f.iter().all(|x| x.rule_id != "PROVENANCE-NEW-PACKAGE-001"));
}
