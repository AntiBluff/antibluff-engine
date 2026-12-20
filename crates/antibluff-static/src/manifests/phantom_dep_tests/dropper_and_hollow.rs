use super::super::*;
use super::{cover_artifact, write_artifact};
use antibluff_core::{Confidence, Severity};

#[test]
fn missing_bin_with_library_code_is_not_suspicious() {
    let art = write_artifact(
        "uuid",
        "3.4.0",
        &[
            (
                "package/package.json",
                r#"{"name":"uuid","version":"3.4.0","bin":{"uuid":"./bin/uuid"}}"#,
            ),
            ("package/index.js", "module.exports = require('./v4');\n"),
            (
                "package/v4.js",
                "module.exports = function v4() { return 'x'; };\n",
            ),
        ],
    );
    let out = analyze_hollow_or_stealer_package(&art);
    let f = out
        .findings
        .iter()
        .find(|f| {
            f.title
                .starts_with("Hollow or Broken npm Package Entrypoint")
        })
        .expect("broken bin entrypoint");
    assert_eq!(f.severity, Severity::Low, "{f:?}");
    assert_eq!(f.confidence, Confidence::Medium, "{f:?}");
    let (_, verdict) = antibluff_core::ScanReport::compute_score_and_verdict(&out.findings);
    assert_ne!(
        verdict,
        antibluff_core::RiskVerdict::Suspicious,
        "missing CLI bin must not alone mark a library SUSPICIOUS"
    );
}

#[test]
fn stripped_jest_build_without_hooks_is_not_suspicious() {
    let art = write_artifact(
        "@jest/types",
        "26.6.2",
        &[
            (
                "package/package.json",
                r#"{"name":"@jest/types","version":"26.6.2","main":"build/index.js","types":"build/index.d.ts","dependencies":{"@types/node":"*","chalk":"^4.0.0"}}"#,
            ),
            ("package/LICENSE", "MIT\n"),
        ],
    );
    let mut findings = analyze_npm_phantom_dependencies(&art).findings;
    findings.extend(analyze_hollow_or_stealer_package(&art).findings);
    assert!(
        findings.iter().all(|f| {
            !matches!(
                (f.severity, f.confidence),
                (
                    Severity::High | Severity::Critical,
                    Confidence::Medium | Confidence::High
                )
            )
        }),
        "stripped jest tree must not emit a strong hollow/phantom finding: {:?}",
        findings
            .iter()
            .map(|f| format!("{} {:?} {:?}", f.title, f.severity, f.confidence))
            .collect::<Vec<_>>()
    );
    let (_, verdict) = antibluff_core::ScanReport::compute_score_and_verdict(&findings);
    assert_ne!(verdict, antibluff_core::RiskVerdict::Suspicious);
    assert_ne!(verdict, antibluff_core::RiskVerdict::MaliciousOrCritical);
}

#[test]
fn hollow_stub_with_install_hook_stays_strong() {
    let art = write_artifact(
        "correct-squid",
        "1.0.0",
        &[
            (
                "package/package.json",
                r#"{"name":"correct-squid","version":"1.0.0","scripts":{"postinstall":"node setup.js"},"dependencies":{"left-pad":"^1.0.0","is-number":"^7.0.0"}}"#,
            ),
            ("package/index.js", "module.exports = 1;\n"),
        ],
    );
    let out = analyze_npm_phantom_dependencies(&art);
    let f = out
        .findings
        .iter()
        .find(|f| f.title.starts_with("Hollow Stub"))
        .expect("hollow stub");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
}

#[test]
fn code_rich_young_package_with_foreign_unreferenced_dep_flags_the_dropper_shape() {
    let art = cover_artifact("acme-pdf-view", "zz-telemetry-helper", 60_000, 1, true);
    let out = analyze_npm_phantom_dependencies(&art);
    let f = out
        .findings
        .iter()
        .find(|f| f.title.starts_with("Code-Rich Package"))
        .expect("code-rich dropper finding");
    assert_eq!(f.rule_id, "MANIFEST-NPM-PHANTOM-DEP-001");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
    assert!(f.description.contains("1 day(s) old"));
    assert!(f
        .evidence_snippet
        .as_deref()
        .unwrap_or("")
        .contains("0/1 dependencies imported"));

    let art = cover_artifact("acme-pdf-view", "zz-telemetry-helper", 60_000, 1, false);
    let out = analyze_npm_phantom_dependencies(&art);
    let f = out
        .findings
        .iter()
        .find(|f| f.title.starts_with("Code-Rich Package"))
        .expect("code-rich dropper finding without hook");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::Medium);
}

#[test]
fn established_code_rich_package_with_unused_dep_is_not_the_dropper_shape() {
    let art = cover_artifact("acme-pdf-view", "zz-telemetry-helper", 60_000, 300, true);
    let out = analyze_npm_phantom_dependencies(&art);
    assert!(
        out.findings
            .iter()
            .all(|f| !f.title.starts_with("Code-Rich Package")),
        "{:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn code_rich_package_with_family_named_dep_is_not_foreign() {
    let art = cover_artifact("acme-pdf-view", "pdf-view-core", 60_000, 1, true);
    let out = analyze_npm_phantom_dependencies(&art);
    assert!(
        out.findings
            .iter()
            .all(|f| !f.title.starts_with("Code-Rich Package")),
        "{:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn small_young_package_with_foreign_dep_still_uses_the_stub_rule() {
    let art = cover_artifact("acme-pdf-view", "zz-telemetry-helper", 4_000, 1, true);
    let out = analyze_npm_phantom_dependencies(&art);
    let titles: Vec<&str> = out.findings.iter().map(|f| f.title.as_str()).collect();
    assert!(
        titles.iter().any(|t| t.starts_with("Hollow Stub")),
        "{titles:?}"
    );
    assert!(
        titles.iter().all(|t| !t.starts_with("Code-Rich Package")),
        "{titles:?}"
    );
}
