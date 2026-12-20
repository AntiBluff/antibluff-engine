use super::super::*;
use super::{pinfo, write_artifact};
use antibluff_core::{Confidence, Severity};
use serde_json::Value;

#[test]
fn a_tool_depends_on_its_own_family_without_importing_it() {
    let cloned = |name: &str| {
        let manifest = serde_json::json!({
            "name": name,
            "version": "30.0.0",
            "dependencies": {"jest-environment-node": "30.0.0", "chalk": "^4.0.0"}
        });
        let art = write_artifact(
            name,
            "30.0.0",
            &[
                ("package/package.json", &manifest.to_string()),
                (
                    "package/build/index.js",
                    "const chalk = require('chalk');\nmodule.exports = () => chalk.green('ok');\n",
                ),
            ],
        );
        analyze_npm_phantom_dependencies(&art)
            .findings
            .iter()
            .any(|f| {
                f.title
                    .starts_with("Injected Unreferenced Runtime Dependency")
            })
    };
    assert!(!cloned("jest-runner"));
    assert!(!cloned("@acme/jest-preset"));
    assert!(cloned("left-pad-utils"));
    assert!(package_name_has_token("@scope/eslint-plugin-x", "eslint"));
    assert!(!package_name_has_token("majestic", "jest"));

    let with_eslint = write_artifact(
        "@acme/cli",
        "1.0.0",
        &[
            (
                "package/package.json",
                r#"{"name":"@acme/cli","version":"1.0.0","repository":{"type":"git","url":"https://github.com/acme/mono.git","directory":"packages/cli"},"dependencies":{"eslint":"^9.0.0","eslint-plugin-unused-imports":"^4.0.0","chalk":"^4.0.0"}}"#,
            ),
            (
                "package/build/index.js",
                "const chalk = require('chalk');\nmodule.exports = () => chalk.green('ok');\n",
            ),
        ],
    );
    assert!(analyze_npm_phantom_dependencies(&with_eslint)
        .findings
        .iter()
        .all(|f| !f
            .title
            .starts_with("Injected Unreferenced Runtime Dependency")));
}

#[test]
fn fixture_manifest_is_not_analyzed() {
    let art = write_artifact(
        "reporter",
        "1.0.0",
        &[
            (
                "package/mock/package.json",
                r#"{"name":"mock-project","version":"1.0.0","dependencies":{"request-promise-native":"^1.0.5"}}"#,
            ),
            ("package/index.js", "module.exports = () => 1;\n"),
            (
                "package/package_info-reporter.json",
                &pinfo("1.0.0", "0.9.0", &[]),
            ),
        ],
    );
    let out = analyze_npm_phantom_dependencies(&art);
    assert!(
        out.findings.is_empty(),
        "{:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn companion_delegation_needs_corroboration_for_established_packages() {
    let files = [
        (
            "package/package.json",
            r#"{"name":"remark-squeeze-paragraphs","version":"4.0.0","dependencies":{"mdast-squeeze-paragraphs":"^4.0.0"}}"#,
        ),
        (
            "package/index.js",
            "var squeeze = require('mdast-squeeze-paragraphs');\nmodule.exports = function(){ return squeeze };\n",
        ),
    ];
    let mut fresh = write_artifact("remark-squeeze-paragraphs", "4.0.0", &files);
    let fresh_out = analyze_npm_phantom_dependencies(&fresh);
    let delegated = |out: &ManifestAnalysisOutput| {
        out.findings
            .iter()
            .find(|f| f.title.starts_with("Delegated Trojan"))
            .cloned()
            .expect("delegation finding")
    };
    assert_eq!(delegated(&fresh_out).severity, Severity::Critical);

    fresh
        .metadata
        .insert("version_count".into(), Value::from(18u64));
    fresh.metadata.insert(
        "first_published_at".into(),
        Value::String((chrono::Utc::now() - chrono::Duration::days(2000)).to_rfc3339()),
    );
    let established = delegated(&analyze_npm_phantom_dependencies(&fresh));
    assert_eq!(established.severity, Severity::Medium);
    assert_eq!(established.confidence, Confidence::Medium);
}

#[test]
fn csp_wasm_unsafe_eval_and_frame_ancestors_are_not_weakened() {
    assert!(!csp_is_weakened(
        r#"{"extension_pages":"script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; frame-ancestors 'self' https://x.com"}"#
    ));
    assert!(csp_is_weakened(
        r#"{"extension_pages":"script-src 'self' 'unsafe-eval'; object-src 'self'"}"#
    ));
    assert!(csp_is_weakened(
        r#"{"extension_pages":"script-src 'self' https://cdn.example.com; object-src 'self'"}"#
    ));
    assert!(!csp_is_weakened(
        r#"{"extension_pages":"script-src 'self'; connect-src https://api.example.com"}"#
    ));
    assert!(!csp_is_weakened(
        r#"{"extension_pages":"script-src 'self' 'wasm-unsafe-eval'; object-src 'none'","sandbox":"sandbox allow-scripts; script-src 'self' 'unsafe-inline' 'unsafe-eval'; connect-src *"}"#
    ));
    assert!(csp_is_weakened(
        r#""script-src 'self' 'unsafe-eval'; object-src 'self'""#
    ));
}
