use super::manifest::{read_plugin_manifest, PluginFormat};
use super::source::{classify_cursor_source, short_ref, tarball_url, CursorSource};
use std::fs;

#[test]
fn classifies_plugin_sources() {
    assert_eq!(
        classify_cursor_source("anysphere/my-plugin").unwrap(),
        CursorSource::GitHub {
            owner: "anysphere".into(),
            repo: "my-plugin".into()
        }
    );
    assert_eq!(
        classify_cursor_source("https://github.com/cursor/plugin-template").unwrap(),
        CursorSource::GitHub {
            owner: "cursor".into(),
            repo: "plugin-template".into()
        }
    );
    assert_eq!(
        classify_cursor_source("https://gitlab.com/acme/cursor-tools.git").unwrap(),
        CursorSource::GitLab {
            owner: "acme".into(),
            repo: "cursor-tools".into()
        }
    );
    assert_eq!(
        classify_cursor_source("https://bitbucket.org/acme/cursor-tools").unwrap(),
        CursorSource::Bitbucket {
            owner: "acme".into(),
            repo: "cursor-tools".into()
        }
    );
    assert!(classify_cursor_source("gitlab.com").is_err());
    assert!(classify_cursor_source("https://example.com/x/y").is_err());
}

#[test]
fn builds_tarball_urls() {
    assert_eq!(
        tarball_url(
            &CursorSource::GitHub {
                owner: "a".into(),
                repo: "b".into()
            },
            "v1"
        ),
        "https://codeload.github.com/a/b/tar.gz/v1"
    );
    assert_eq!(
        tarball_url(
            &CursorSource::GitLab {
                owner: "a".into(),
                repo: "b".into()
            },
            "HEAD"
        ),
        "https://gitlab.com/a/b/-/archive/HEAD/b-HEAD.tar.gz"
    );
    assert_eq!(
        tarball_url(
            &CursorSource::Bitbucket {
                owner: "a".into(),
                repo: "b".into()
            },
            "HEAD"
        ),
        "https://bitbucket.org/a/b/get/HEAD.tar.gz"
    );
    assert_eq!(short_ref(&"a".repeat(40)), "a".repeat(12));
}

#[test]
fn recognizes_plugin_manifests() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_plugin_manifest(dir.path()).is_none());

    // Cursor Plugin format.
    let cursor_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(cursor_dir.path().join(".cursor-plugin")).unwrap();
    fs::write(
        cursor_dir.path().join(".cursor-plugin/plugin.json"),
        r#"{"name":"enterprise-plugin","version":"1.2.0"}"#,
    )
    .unwrap();
    let plugin = read_plugin_manifest(cursor_dir.path()).unwrap();
    assert_eq!(plugin.format, PluginFormat::Cursor);
    assert_eq!(
        plugin.doc.get("name").and_then(|v| v.as_str()),
        Some("enterprise-plugin")
    );

    // Agent Plugins format.
    let agent_dir = tempfile::tempdir().unwrap();
    fs::write(
        agent_dir.path().join("plugin.json"),
        r#"{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"portable","version":"0.1.0"}"#,
    )
    .unwrap();
    let plugin = read_plugin_manifest(agent_dir.path()).unwrap();
    assert_eq!(plugin.format, PluginFormat::AgentPlugins);

    // Multi-plugin marketplace repository.
    let mkt_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(mkt_dir.path().join(".cursor-plugin")).unwrap();
    fs::write(
        mkt_dir.path().join(".cursor-plugin/marketplace.json"),
        r#"{"name":"my-marketplace","plugins":[{"name":"plugin-one","source":"plugin-one"}]}"#,
    )
    .unwrap();
    let plugin = read_plugin_manifest(mkt_dir.path()).unwrap();
    assert_eq!(plugin.format, PluginFormat::Marketplace);
}
