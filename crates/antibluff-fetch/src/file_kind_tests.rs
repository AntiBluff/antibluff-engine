use super::classify::classify_file_kind;
use antibluff_core::FileKind;
use std::path::PathBuf;

fn kind_for(name: &str, header: &[u8]) -> FileKind {
    classify_file_kind(&PathBuf::from(name), header)
}

#[test]
fn deb_archive_disguised_as_js_is_archive() {
    // Real dropper shape: a Debian package hidden behind a JS-comment prefix.
    let mut header =
        b"/** !<arch>\ndebian-binary/  0           0     0     644     4         `\n".to_vec();
    header.resize(64, 0);
    assert_eq!(kind_for("index.js", &header), FileKind::Archive);
}

#[test]
fn plain_deb_file_is_archive() {
    let mut header =
        b"!<arch>\ndebian-binary/  0           0     0     644     4         `".to_vec();
    header.resize(64, 0);
    assert_eq!(kind_for("payload.deb", &header), FileKind::Archive);
}

#[test]
fn zip_magic_in_a_python_file_is_archive() {
    let mut header = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
    header.resize(64, 0);
    assert_eq!(kind_for("helper.py", &header), FileKind::Archive);
}

#[test]
fn ordinary_js_stays_javascript() {
    let header = b"#!/usr/bin/env node\nconst path = require('path');\nmodule.exports";
    assert_eq!(kind_for("index.js", header), FileKind::JavaScript);
}

#[test]
fn real_zip_extension_stays_archive() {
    let mut header = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
    header.resize(64, 0);
    assert_eq!(kind_for("bundle.zip", &header), FileKind::Archive);
}
