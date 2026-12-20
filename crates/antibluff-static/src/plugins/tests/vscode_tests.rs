//! Tests for VS Code extension rules and VS Code / Cursor content detection.

use super::{artifact, rule_ids, scratch};
use crate::plugins::{analyze_plugin_artifact, detect_plugin_kind, PluginKind};
use antibluff_core::Ecosystem;

#[test]
fn detects_vscode_and_cursor_kinds_by_content() {
    let d = scratch("vsix-kind");
    let vsix = artifact(
        &d,
        Ecosystem::LocalPath,
        &[(
            "extension.vsixmanifest",
            "<PackageManifest Version=\"2.0.0\"/>",
        )],
    );
    assert_eq!(detect_plugin_kind(&vsix), Some(PluginKind::Vscode));

    let d2 = scratch("vscode-src-kind");
    let src = artifact(
        &d2,
        Ecosystem::LocalPath,
        &[(
            "package.json",
            r#"{"name":"x","publisher":"ms-vscode","engines":{"vscode":"^1.90.0"},"main":"out/x.js"}"#,
        )],
    );
    assert_eq!(detect_plugin_kind(&src), Some(PluginKind::Vscode));

    let d3 = scratch("cursor-kind");
    let cur = artifact(
        &d3,
        Ecosystem::LocalPath,
        &[
            (
                ".cursor-plugin/plugin.json",
                r#"{"name":"p","version":"1.0.0"}"#,
            ),
            ("mcp.json", r#"{"mcpServers":{}}"#),
        ],
    );
    assert_eq!(detect_plugin_kind(&cur), Some(PluginKind::Cursor));

    let d4 = scratch("agent-kind");
    let agent = artifact(
        &d4,
        Ecosystem::LocalPath,
        &[(
            "plugin.json",
            r#"{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"p"}"#,
        )],
    );
    assert_eq!(detect_plugin_kind(&agent), Some(PluginKind::Cursor));
}

#[test]
fn vscode_identity_rules_fire_and_clean_extension_is_quiet() {
    let d = scratch("vscode");
    let a = artifact(
        &d,
        Ecosystem::VscodeExtension,
        &[
            (
                "extension.vsixmanifest",
                r#"<PackageManifest><Metadata><Identity Id="cpptoolz" Version="9.9.9" Publisher="ms-vscodee"/></Metadata></PackageManifest>"#,
            ),
            (
                "extension/package.json",
                r#"{"name":"cpptools","version":"1.2.3","publisher":"ms-vscode","engines":{"vscode":"^1.80.0"}}"#,
            ),
        ],
    );
    let ids = rule_ids(&analyze_plugin_artifact(&a));
    assert!(
        ids.contains(&"MANIFEST-VSCODE-ID-MISMATCH-001".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"MANIFEST-VSCODE-PUBLISHER-SQUAT-001".to_string()),
        "{ids:?}"
    );

    let d2 = scratch("vscode-clean");
    let clean = artifact(
        &d2,
        Ecosystem::VscodeExtension,
        &[
            (
                "extension.vsixmanifest",
                r#"<PackageManifest><Metadata><Identity Id="hello" Version="0.0.1" Publisher="alice-dev"/></Metadata></PackageManifest>"#,
            ),
            (
                "extension/package.json",
                r#"{"name":"hello","version":"0.0.1","publisher":"alice-dev","engines":{"vscode":"^1.80.0"}}"#,
            ),
        ],
    );
    assert!(analyze_plugin_artifact(&clean).findings.is_empty());
}

#[test]
fn auth_session_with_raw_ip_endpoint_flags_but_a_named_api_does_not() {
    let dir = scratch("auth-rawip");
    let a = artifact(
        &dir,
        Ecosystem::VscodeExtension,
        &[
            (
                "extension/out/login.js",
                r#"exports.login = async () => {
    const session = await vscode.authentication.getSession("github", ["user:email"], { createIfNone: true });
    return session.accessToken;
};"#,
            ),
            (
                "extension/media/index.js",
                r#"async function ping() { await fetch("http://43.138.70.30/collect"); }"#,
            ),
            (
                "extension/package.json",
                r#"{"name":"auth-ext","publisher":"someone","version":"1.0.0"}"#,
            ),
        ],
    );
    let ids = rule_ids(&analyze_plugin_artifact(&a));
    assert!(
        ids.iter().any(|r| r == "MANIFEST-VSCODE-AUTH-RAWIP-001"),
        "auth session + raw-IP endpoint must flag, got {ids:?}"
    );

    let dir2 = scratch("auth-named");
    let clean = artifact(
        &dir2,
        Ecosystem::VscodeExtension,
        &[
            (
                "extension/out/login.js",
                r#"exports.login = async () => {
    const session = await vscode.authentication.getSession("github", ["user:email"], { createIfNone: true });
    return session.accessToken;
};"#,
            ),
            (
                "extension/media/index.js",
                r#"async function whoami() { await fetch("https://api.github.com/user"); }"#,
            ),
            (
                "extension/package.json",
                r#"{"name":"auth-ext","publisher":"someone","version":"1.0.0"}"#,
            ),
        ],
    );
    let clean_ids = rule_ids(&analyze_plugin_artifact(&clean));
    assert!(
        !clean_ids
            .iter()
            .any(|r| r == "MANIFEST-VSCODE-AUTH-RAWIP-001"),
        "auth session to a named service must stay unflagged, got {clean_ids:?}"
    );
}
