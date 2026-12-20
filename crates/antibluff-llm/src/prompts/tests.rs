use super::*;
use antibluff_core::Ecosystem;
use std::collections::BTreeMap;

#[test]
fn known_names_are_replaced_in_one_pass() {
    let rendered = render_template(
        "Package: {name}@{version} ({ecosystem}) {missing} {{keep}}",
        &[
            ("name", "left-padder"),
            ("version", "1.4.2"),
            ("ecosystem", "npm"),
        ],
    );
    assert_eq!(
        rendered,
        "Package: left-padder@1.4.2 (npm) {missing} {{keep}}"
    );
}

#[test]
fn a_value_containing_braces_is_not_rescanned() {
    let rendered = render_template("{a} {b}", &[("a", "{b}-value"), ("b", "later")]);
    assert_eq!(rendered, "{b}-value later");
}

#[test]
fn blank_overrides_fall_back_to_the_default_texts() {
    let context = ContextTextOverrides {
        trust_models: BTreeMap::from([("npm".to_string(), "   ".to_string())]),
        ..ContextTextOverrides::default()
    };
    assert_eq!(
        context.trust_model(Ecosystem::Npm),
        default_trust_model(Ecosystem::Npm)
    );
    let (label, _) = context.project_type("frontend");
    assert_eq!(label, "Frontend UI / Styling / Component Library");
    // An unknown key resolves to the general type, like inference does.
    let (label, _) = context.project_type("no-such-type");
    assert_eq!(label, "General Software Package / Library");
}

#[test]
fn every_ecosystem_has_exactly_one_trust_model_entry() {
    for key in TRUST_MODELS.iter().map(|(key, _)| *key) {
        let _ = key;
    }
    let ecosystems = [
        Ecosystem::Npm,
        Ecosystem::PyPi,
        Ecosystem::Homebrew,
        Ecosystem::BrowserExtension,
        Ecosystem::ObsidianPlugin,
        Ecosystem::OhMyZsh,
        Ecosystem::InsomniaPlugin,
        Ecosystem::FigmaPlugin,
        Ecosystem::VscodeExtension,
        Ecosystem::CursorPlugin,
        Ecosystem::RaycastExtension,
        Ecosystem::NeovimPlugin,
        Ecosystem::ComfyUi,
        Ecosystem::LocalPath,
    ];
    let mut keys: Vec<&str> = ecosystems.iter().copied().map(trust_model_key).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(
        keys.len(),
        ecosystems.len(),
        "every ecosystem key is unique"
    );
    for ecosystem in ecosystems {
        assert!(
            !default_trust_model(ecosystem).is_empty(),
            "{:?} has a trust model",
            ecosystem
        );
    }
}

#[test]
fn the_context_block_template_renders_the_calibrated_block() {
    // The template must reproduce, field for field, the block the engine
    // has always sent: this is the byte-parity guard for the wrapper.
    let vars: [(&str, &str); 14] = [
        ("ecosystem", "npm"),
        (
            "runtime_trust_model",
            "Node.js package. Install-time lifecycle scripts run.",
        ),
        ("verified_trusted_provider", "NO (unverified publisher)"),
        ("declared_publisher_or_author", "(none declared)"),
        (
            "declared_repository_or_homepage",
            "https://example.test/pkg",
        ),
        ("declared_summary", "Pads strings on the left."),
        (
            "inferred_project_type",
            "General Software Package / Library",
        ),
        ("expected_work", "Standard library functionality."),
        ("total_files", "12"),
        ("js_ts_files", "3"),
        ("python_files", "0"),
        ("native_binaries", "1"),
        ("anomaly_count", "2"),
        ("anomalies", "[STATIC-X] first\n  [STATIC-Y] second"),
    ];
    let rendered = render_template(DEFAULT_CONTEXT_BLOCK_TEMPLATE, &vars);
    let expected = "=== PROJECT CONTEXT & EXPECTED WORK ===\n\
         - Ecosystem: npm\n\
         - Runtime Trust Model: Node.js package. Install-time lifecycle scripts run.\n\
         - Verified Trusted Provider: NO (unverified publisher)\n\
         - Declared Publisher / Author: (none declared)\n\
         - Declared Repository / Homepage: https://example.test/pkg\n\
         - Declared Summary: Pads strings on the left.\n\
         - Inferred Project Type: General Software Package / Library\n\
         - Expected Work of Project: Standard library functionality.\n\
         - File Inventory: 12 total files (3 JS/TS, 0 Python, 1 Native Binaries)\n\
         - Observed Static/Binary/Archive Anomalies (2):\n\
         \x20 [STATIC-X] first\n\
         \x20 [STATIC-Y] second";
    assert_eq!(rendered, expected);
}
