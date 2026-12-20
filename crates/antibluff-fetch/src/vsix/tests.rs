use super::archive::normalize_vsix_bytes;
use super::marketplace::{select_version, CURSOR_GALLERY, VISUAL_STUDIO_MARKETPLACE};
use super::source::{resolve_source, VsixSource};
use antibluff_core::TargetSpec;
use serde_json::{json, Value};

#[test]
fn resolves_sources() {
    let mk = |raw: &str| {
        let spec = TargetSpec::parse(raw).unwrap();
        resolve_source(&spec).unwrap()
    };
    match mk("vscode:ms-vscode.cpptools") {
        VsixSource::Marketplace { publisher, name } => {
            assert_eq!(
                (publisher.as_str(), name.as_str()),
                ("ms-vscode", "cpptools")
            );
        }
        other => panic!("{:?}", other),
    }
    match mk("vsix:redhat.java@1.59.0") {
        VsixSource::Marketplace { publisher, name } => {
            assert_eq!((publisher.as_str(), name.as_str()), ("redhat", "java"));
        }
        other => panic!("{:?}", other),
    }
    match mk("https://marketplace.visualstudio.com/items?itemName=ms-python.python") {
        VsixSource::Marketplace { publisher, name } => {
            assert_eq!((publisher.as_str(), name.as_str()), ("ms-python", "python"));
        }
        other => panic!("{:?}", other),
    }
    match mk("https://open-vsx.org/extension/redhat/java") {
        VsixSource::OpenVsx { namespace, name } => {
            assert_eq!((namespace.as_str(), name.as_str()), ("redhat", "java"));
        }
        other => panic!("{:?}", other),
    }
    match mk("https://example.com/dl/some-extension.vsix") {
        VsixSource::DirectUrl { .. } => {}
        other => panic!("{:?}", other),
    }
}

#[test]
fn selects_version_preferring_neutral_platform() {
    let entry = |version: &str, tp: Option<&str>, preview: bool| {
        let mut e = json!({ "version": version, "files": [] });
        if let Some(tp) = tp {
            e["targetPlatform"] = Value::String(tp.to_string());
        }
        if preview {
            e["flags"] = Value::String("preview, validated".to_string());
        }
        e
    };
    let versions = vec![
        entry("1.2.0", Some("linux-x64"), false),
        entry("1.2.0", Some("darwin-arm64"), false),
        entry("1.2.0", None, false),
        entry("1.2.0", Some("universal"), false),
        entry("1.1.0", None, false),
    ];
    let picked = select_version(&versions, Some("1.2.0")).unwrap();
    assert!(picked.get("targetPlatform").is_none());

    let with_preview = vec![entry("2.0.0-rc", None, true), entry("1.9.0", None, false)];
    let picked = select_version(&with_preview, None).unwrap();
    assert_eq!(picked["version"].as_str(), Some("1.9.0"));
}

#[test]
fn normalizes_gzip_and_zip_bodies() {
    let zip: Vec<u8> = b"PK\x03\x04rest-of-zip".to_vec();
    assert_eq!(normalize_vsix_bytes(&zip).unwrap(), zip);

    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    use std::io::Write;
    enc.write_all(b"PK\x03\x04fake-vsix-body").unwrap();
    let gz = enc.finish().unwrap();
    let out = normalize_vsix_bytes(&gz).unwrap();
    assert_eq!(out, b"PK\x03\x04fake-vsix-body".to_vec());

    assert!(normalize_vsix_bytes(b"not-a-vsix").is_err());
}

#[test]
fn cursor_gallery_speaks_the_marketplace_protocol() {
    // Cursor's gallery is a marketplace mirror: the same `extensionquery` and
    // `publishers/{p}/vsextensions/{n}/{v}/vspackage` endpoints, on
    // `marketplace.cursorapi.com` (both verified against the live service).
    for gallery in [&VISUAL_STUDIO_MARKETPLACE, &CURSOR_GALLERY] {
        assert!(gallery
            .query_url
            .ends_with("/_apis/public/gallery/extensionquery"));
        assert!(gallery
            .vspackage_base
            .ends_with("/_apis/public/gallery/publishers"));
    }
    assert_eq!(
        CURSOR_GALLERY.source_id, "cursor-gallery",
        "Cursor-served artifacts must not claim marketplace provenance"
    );
}
