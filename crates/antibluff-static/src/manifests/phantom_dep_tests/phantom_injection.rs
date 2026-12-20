use super::super::*;
use super::{newly_injected, pinfo, write_artifact};
use antibluff_core::{Confidence, Severity};

#[test]
fn helper_and_same_scope_deps_are_not_newly_injected() {
    let art = write_artifact(
        "@acme/widget",
        "1.1.0",
        &[
            (
                "package/package.json",
                r#"{"name":"@acme/widget","version":"1.1.0","dependencies":{"tslib":"^2.0.0","@acme/core":"^1.0.0","left-pad":"^1.0.0"}}"#,
            ),
            ("package/dist/index.js", "export const x = 1;\n"),
            ("package/README.md", "Uses left-pad under the hood.\n"),
            (
                "package/package_info-acme.json",
                &pinfo("1.1.0", "1.0.0", &[]),
            ),
        ],
    );
    let out = analyze_npm_phantom_dependencies(&art);
    assert!(
        newly_injected(&out).is_empty(),
        "{:?}",
        newly_injected(&out)
    );
}

#[test]
fn genuinely_unreferenced_new_dep_is_strong_but_not_hard() {
    let art = write_artifact(
        "widget",
        "1.1.0",
        &[
            (
                "package/package.json",
                r#"{"name":"widget","version":"1.1.0","dependencies":{"evil-loader":"^0.0.1"}}"#,
            ),
            ("package/index.js", "module.exports = () => 1;\n"),
            (
                "package/package_info-widget.json",
                &pinfo("1.1.0", "1.0.0", &[]),
            ),
        ],
    );
    let out = analyze_npm_phantom_dependencies(&art);
    let f = out
        .findings
        .iter()
        .find(|f| f.title.starts_with("Newly Injected"))
        .expect("newly injected finding");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(!antibluff_core::is_hard_invariant(f));
    let (_, verdict) = antibluff_core::ScanReport::compute_score_and_verdict(&out.findings);
    assert_ne!(verdict, antibluff_core::RiskVerdict::MaliciousOrCritical);
}

#[test]
fn a_new_member_of_a_family_the_package_already_uses_is_not_injected() {
    let peer = write_artifact(
        "@acme/lang",
        "1.1.0",
        &[
            (
                "package/package.json",
                r#"{"name":"@acme/lang","version":"1.1.0","dependencies":{"@lezer/lr":"^1.0.0","@lezer/common":"^1.2.0"}}"#,
            ),
            (
                "package/index.js",
                "import { LRParser } from '@lezer/lr';\nexport const p = LRParser;\n",
            ),
            (
                "package/package_info-acme-lang.json",
                &pinfo("1.1.0", "1.0.0", &["@lezer/lr"]),
            ),
        ],
    );
    assert!(
        newly_injected(&analyze_npm_phantom_dependencies(&peer)).is_empty(),
        "{:?}",
        newly_injected(&analyze_npm_phantom_dependencies(&peer))
    );

    let alone = write_artifact(
        "@acme/lang",
        "1.1.0",
        &[
            (
                "package/package.json",
                r#"{"name":"@acme/lang","version":"1.1.0","dependencies":{"@lezer/lr":"^1.0.0","evil-loader":"^0.0.1"}}"#,
            ),
            (
                "package/index.js",
                "import { LRParser } from '@lezer/lr';\nexport const p = LRParser;\n",
            ),
            (
                "package/package_info-acme-lang.json",
                &pinfo("1.1.0", "1.0.0", &["@lezer/lr"]),
            ),
        ],
    );
    let titles = newly_injected(&analyze_npm_phantom_dependencies(&alone));
    assert_eq!(titles.len(), 1, "{titles:?}");
    assert!(titles[0].contains("evil-loader"), "{titles:?}");
}

#[test]
fn a_new_util_peer_next_to_a_referenced_util_is_not_injected() {
    let art = write_artifact(
        "mdast-util-math",
        "2.1.0",
        &[
            (
                "package/package.json",
                r#"{"name":"mdast-util-math","version":"2.1.0","dependencies":{"unist-util-remove-position":"^5.0.0","unist-util-visit":"^5.0.0"}}"#,
            ),
            (
                "package/index.js",
                "import { visit } from 'unist-util-visit';\nexport function math() { visit(); }\n",
            ),
            (
                "package/package_info-mdast-util-math.json",
                &pinfo("2.1.0", "2.0.0", &["unist-util-visit"]),
            ),
        ],
    );
    assert!(
        newly_injected(&analyze_npm_phantom_dependencies(&art)).is_empty(),
        "{:?}",
        newly_injected(&analyze_npm_phantom_dependencies(&art))
    );
}
