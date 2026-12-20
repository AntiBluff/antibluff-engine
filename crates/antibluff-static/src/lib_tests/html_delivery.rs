//! HTML delivery status (`html_delivery_paths`) and inline-script grading tests.

use crate::{ast_taint, html_delivery_paths, StaticAnalyzer};
use antibluff_core::{Confidence, ExtractedArtifact, FileKind, Finding, Severity};
use std::collections::BTreeMap;

fn write_html_artifact(name: &str, files: &[(&str, &str)]) -> ExtractedArtifact {
    let dir = std::env::temp_dir().join(format!(
        "antibluff-html-{}-{}",
        std::process::id(),
        name.replace(['/', '.'], "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut out_files = Vec::new();
    for (rel, body) in files {
        let abs = dir.join(rel);
        std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
        std::fs::write(&abs, body).unwrap();
        let kind = if rel.ends_with(".js") {
            FileKind::JavaScript
        } else if rel.ends_with(".json") {
            FileKind::ManifestJson
        } else {
            FileKind::Other
        };
        out_files.push(antibluff_core::ArtifactFile {
            relative_path: rel.to_string(),
            absolute_path: abs,
            size_bytes: body.len() as u64,
            sha256: String::new(),
            kind,
        });
    }
    ExtractedArtifact {
        target: antibluff_core::TargetSpec {
            raw_input: format!("npm:{name}"),
            ecosystem: antibluff_core::Ecosystem::Npm,
            name: name.to_string(),
            version: Some("1.0.0".to_string()),
            source_url: None,
            local_path: None,
        },
        resolved_name: name.to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir,
        files: out_files,
        dependencies: vec![],
        metadata: BTreeMap::new(),
    }
}

/// A synthetic obfuscator.io-style stub: enough `_0x` identifiers for the obfuscator detector,
/// no capability content. Synthetic on purpose — no sample-derived bytes.
const OBFUSCATED_INLINE_SCRIPT: &str = r#"
var _0x1a2b = 3, _0x3c4d = 1, _0x5e6f = 4, _0x7a8b = 0, _0x9c0d = 5, _0x1e2f = 9;
var _0x3a4b = _0x5c6d + _0x7e8f, _0x9a0b = _0x1b2c * _0x3d4e;
function _0x5f6a(x) { return x + _0x7182 + _0x2a3b + _0x4c5d; }
var _0x6e7f = _0x8a9b(_0x0c1d, _0x2e3f);
"#;

fn html_page(script: &str) -> String {
    format!("<html><head><title>x</title></head><body><script>{script}</script></body></html>")
}

#[test]
fn declared_html_entrypoint_is_delivery() {
    let art = write_html_artifact(
        "declared-html",
        &[
            (
                "package.json",
                r#"{"name":"declared-html","main":"./index.html"}"#,
            ),
            ("index.html", &html_page(OBFUSCATED_INLINE_SCRIPT)),
        ],
    );
    let delivery = html_delivery_paths(&art);
    assert_eq!(delivery.len(), 1);
    assert!(delivery.contains("index.html"));
}

#[test]
fn demo_html_beside_real_code_is_not_delivery() {
    let art = write_html_artifact(
        "demo-html",
        &[
            (
                "package.json",
                r#"{"name":"demo-html","main":"./lib/index.js"}"#,
            ),
            (
                "lib/index.js",
                "module.exports = function add(a, b) { return a + b; };",
            ),
            ("docs/index.html", &html_page(OBFUSCATED_INLINE_SCRIPT)),
            ("examples/index.html", &html_page(OBFUSCATED_INLINE_SCRIPT)),
        ],
    );
    let delivery = html_delivery_paths(&art);
    assert!(delivery.is_empty(), "delivery set: {delivery:?}");
}

#[test]
fn html_in_a_package_without_any_other_code_is_delivery() {
    let art = write_html_artifact(
        "only-html",
        &[
            ("package.json", r#"{"name":"only-html"}"#),
            ("index.html", &html_page(OBFUSCATED_INLINE_SCRIPT)),
        ],
    );
    let delivery = html_delivery_paths(&art);
    assert_eq!(delivery.len(), 1);
    assert!(delivery.contains("index.html"));
}

#[test]
fn obfuscated_inline_script_runs_at_full_grade_when_html_is_the_delivery() {
    let art = write_html_artifact(
        "obf-html-delivery",
        &[
            (
                "package.json",
                r#"{"name":"obf-html-delivery","main":"index.html"}"#,
            ),
            ("index.html", &html_page(OBFUSCATED_INLINE_SCRIPT)),
        ],
    );
    let out = StaticAnalyzer::new().analyze_artifact(&art);
    let entropy: Vec<&Finding> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "DEOBF-ENTROPY-001")
        .collect();
    assert_eq!(
        entropy.len(),
        1,
        "findings: {:?}",
        out.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
    );
    assert_eq!(entropy[0].severity, Severity::Critical);
    assert_eq!(entropy[0].confidence, Confidence::High);
    assert!(!entropy[0].description.contains(ast_taint::ROLE_CAPPED_MARK));
}

#[test]
fn demo_inline_script_stays_role_capped() {
    let art = write_html_artifact(
        "obf-html-demo",
        &[
            (
                "package.json",
                r#"{"name":"obf-html-demo","main":"./lib/index.js"}"#,
            ),
            (
                "lib/index.js",
                "module.exports = function id(x) { return x; };",
            ),
            ("docs/index.html", &html_page(OBFUSCATED_INLINE_SCRIPT)),
        ],
    );
    let out = StaticAnalyzer::new().analyze_artifact(&art);
    let entropy: Vec<&Finding> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "DEOBF-ENTROPY-001")
        .collect();
    assert_eq!(entropy.len(), 1);
    assert_eq!(entropy[0].severity, Severity::Medium);
    assert_eq!(entropy[0].confidence, Confidence::Medium);
    assert!(entropy[0].description.contains(ast_taint::ROLE_CAPPED_MARK));
}
