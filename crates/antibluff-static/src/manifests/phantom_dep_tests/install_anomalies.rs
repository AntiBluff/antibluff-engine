use super::super::*;
use super::{install_findings, write_artifact};
use antibluff_core::{Ecosystem, Severity};

#[test]
fn a_git_dependency_the_previous_release_did_not_have_is_reported() {
    let manifest = r#"{"name":"chart-kit","version":"1.0.4","dependencies":{"left-pad":"^1.0.0"},
        "optionalDependencies":{"@kit/setup":"github:kit/core#7cb42f57561c321ecb09b4552802ae0ac55b3a7a"}}"#;
    let history = serde_json::json!({"versions": {
        "1.0.3": {"dependencies": {"left-pad": "^1.0.0"}},
        "1.0.4": {}
    }})
    .to_string();
    let a = write_artifact(
        "chart-kit",
        "1.0.4",
        &[
            ("package/package.json", manifest),
            ("package_info-chart-kit-1.0.4.json", &history),
            ("package/index.js", "module.exports = require('left-pad');"),
        ],
    );
    let found = install_findings(&a);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "MANIFEST-NPM-URLDEP-001");
    assert_eq!(found[0].1, Severity::High);
}

#[test]
fn a_git_dependency_is_not_new_when_the_previous_release_had_one_or_is_unknown() {
    let manifest = r#"{"name":"chart-kit","version":"1.0.4",
        "dependencies":{"core":"github:kit/core#7cb42f57561c321ecb09b4552802ae0ac55b3a7a"}}"#;
    // The previous release already installed it from git (another commit).
    let mut a = write_artifact(
        "chart-kit",
        "1.0.4",
        &[("package/package.json", manifest), ("package/index.js", "")],
    );
    a.metadata
        .insert("previous_version".into(), serde_json::json!("1.0.3"));
    a.metadata.insert(
        "previous_dependencies".into(),
        serde_json::json!({"core": "github:kit/core#v1"}),
    );
    assert!(install_findings(&a).is_empty());
    // The registry knows the previous release and it had no such dependency.
    a.metadata.insert(
        "previous_dependencies".into(),
        serde_json::json!({"core": "^1.0.0"}),
    );
    assert_eq!(install_findings(&a).len(), 1);
    // No earlier release is known: nothing to compare with.
    a.metadata.clear();
    assert!(install_findings(&a).is_empty());
    // It is still an anomaly for the audit stage.
    assert_eq!(npm_install_anomalies(&a).len(), 1);
}

#[test]
fn an_install_hook_whose_script_is_not_shipped_is_reported() {
    let hook = |command: &str| {
        format!(r#"{{"name":"ui-kit","version":"2.13.3","scripts":{{"postinstall":"{command}"}}}}"#)
    };
    let missing = write_artifact(
        "ui-kit",
        "2.13.3",
        &[
            ("package/package.json", &hook("node lib/utils/support.js")),
            ("package/lib/index.js", ""),
        ],
    );
    let found = install_findings(&missing);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "MANIFEST-NPM-HOOK-TARGET-001");
    assert_eq!(found[0].1, Severity::High);

    let tolerated = write_artifact(
        "ui-kit",
        "2.13.4",
        &[
            (
                "package/package.json",
                &hook("node scripts/dev-setup.js || true"),
            ),
            ("package/lib/index.js", ""),
        ],
    );
    assert_eq!(install_findings(&tolerated)[0].1, Severity::Medium);

    let shipped = write_artifact(
        "ui-kit",
        "2.13.5",
        &[
            ("package/package.json", &hook("node lib/utils/support")),
            ("package/lib/utils/support.cjs", "console.log('thanks')"),
        ],
    );
    assert!(install_findings(&shipped).is_empty());
}

#[test]
fn the_package_manager_guard_is_not_a_high_risk_hook() {
    let manifest = |command: &str| {
        format!(r#"{{"name":"player","version":"3.8.5","scripts":{{"preinstall":"{command}"}}}}"#)
    };
    let severity_of = |command: &str| {
        analyze_package_json("package/package.json", &manifest(command))
            .findings
            .into_iter()
            .find(|f| f.rule_id == "MANIFEST-NPM-HOOK-001")
            .map(|f| f.severity)
    };
    assert!(severity_of("npx only-allow pnpm").is_some_and(|s| s < Severity::High));
    assert!(severity_of("npx some-unknown-tool").is_some_and(|s| s >= Severity::High));
}

#[test]
fn a_vs_code_extension_has_no_install_anomalies() {
    let manifest = r#"{"name":"lint-ext","version":"3.0.0","engines":{"vscode":"^1.90.0"},
        "scripts":{"postinstall":"node ./build/setup.js"},"dependencies":{"core":"github:kit/core"}}"#;
    let a = write_artifact("lint-ext", "3.0.0", &[("extension/package.json", manifest)]);
    assert!(npm_install_anomalies(&a).is_empty());
}

#[test]
fn install_anomalies_skip_pypi_but_keep_local_npm_archives() {
    let files = [
        (
            "package/package.json",
            r#"{"name":"ui-kit","version":"1.0.0","scripts":{"postinstall":"node missing.js"}}"#,
        ),
        ("package/index.js", ""),
    ];
    let mut local = write_artifact("ui-kit", "1.0.0", &files);
    local.target.ecosystem = Ecosystem::LocalPath;
    assert_eq!(npm_install_anomalies(&local).len(), 1);

    let mut pypi = write_artifact("ui-kit", "1.0.0", &files);
    pypi.target.ecosystem = Ecosystem::PyPi;
    assert!(npm_install_anomalies(&pypi).is_empty());
}

#[test]
fn previous_version_is_highest_lower_on_same_major_line() {
    let versions: Vec<String> = ["1.9.0", "2.0.0", "1.9.1", "2.1.0", "2.2.0-beta.1", "3.0.0"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        select_previous_version(versions.iter(), "2.1.0").map(String::as_str),
        Some("2.0.0")
    );
    assert_eq!(
        select_previous_version(versions.iter(), "1.9.1").map(String::as_str),
        Some("1.9.0")
    );
    assert_eq!(
        select_previous_version(versions.iter(), "2.2.0").map(String::as_str),
        Some("2.1.0")
    );
    assert_eq!(
        select_previous_version(versions.iter(), "2.2.0-beta.2").map(String::as_str),
        Some("2.2.0-beta.1")
    );
    assert_eq!(select_previous_version(versions.iter(), "3.0.0"), None);
    let betas: Vec<String> = ["0.6.0", "1.0.0-beta.24", "1.0.0-beta.25", "1.0.1"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        select_previous_version(betas.iter(), "1.0.1").map(String::as_str),
        Some("1.0.0-beta.25")
    );
    assert_eq!(parse_simple_semver("v1.2"), Some((1, 2, 0, None)));
    assert_eq!(parse_simple_semver("1.2.3-rc.4"), Some((1, 2, 3, Some(4))));
    assert_eq!(parse_simple_semver("1.x"), None);
}
