use antibluff_core::{ExtractedArtifact, FileKind, SuspiciousSlice};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

static CTX_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn context_artifact(
    description: &str,
    metadata: &[(&str, Value)],
) -> (std::collections::BTreeMap<String, Value>, ExtractedArtifact) {
    let seq = CTX_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("hz-ctx-{}-{seq}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let pkg = dir.join("package.json");
    let _ = std::fs::write(
        &pkg,
        format!(r#"{{"name":"ctx-pkg","description":"{description}"}}"#),
    );
    let meta: std::collections::BTreeMap<String, Value> = metadata
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let artifact = ExtractedArtifact {
        target: antibluff_core::TargetSpec::parse("npm:ctx-pkg").unwrap(),
        resolved_name: "ctx-pkg".into(),
        resolved_version: "1.0.0".into(),
        download_urls: vec![],
        archive_sha256: String::new(),
        extract_dir: dir.clone(),
        files: vec![antibluff_core::ArtifactFile {
            relative_path: "package.json".into(),
            absolute_path: pkg,
            size_bytes: 40,
            sha256: String::new(),
            kind: FileKind::ManifestJson,
        }],
        dependencies: vec![],
        metadata: meta.clone(),
    };
    (meta, artifact)
}

fn note_for(artifact: &ExtractedArtifact) -> Option<String> {
    crate::slices::registry_reputation_note(artifact)
}

fn vendor_note_for(declared_url: &str, slice_codes: &[&str]) -> Option<String> {
    let slices: Vec<SuspiciousSlice> = slice_codes
        .iter()
        .enumerate()
        .map(|(i, code)| SuspiciousSlice {
            id: format!("s{i}"),
            file_path: format!("cell_{i}.js"),
            language: "javascript".into(),
            trigger_reason: "test".into(),
            sources: vec![],
            sinks: vec![],
            start_line: 1,
            end_line: 3,
            code: (*code).to_string(),
        })
        .collect();
    crate::slices::vendor_binding_note(declared_url, &slices)
}

#[test]
fn vendor_note_binds_observed_hosts_to_declared_domains() {
    assert_eq!(
        vendor_note_for(
            "https://docs.vendor.example",
            &["await client.widgets.create({}); fetch('https://api.vendor.example/v1');"]
        )
        .as_deref(),
        Some("[vendor endpoints: of the 1 distinct network host(s) referenced in the audited code, 1 match the package's declared repository/homepage domain (vendor.example)]")
    );
    assert_eq!(
        vendor_note_for(
            "https://github.com/vendor-org/vendor-plugin",
            &["fetch('https://api.vendor.example/v1');"]
        ),
        None
    );
}

#[test]
fn vendor_note_is_absent_without_bindable_sides() {
    assert_eq!(
        vendor_note_for(
            "https://github.com/some-org/some-repo",
            &["fetch('https://x.example')"]
        ),
        None
    );
    assert_eq!(
        vendor_note_for("https://vendor.example", &["const x = 1;"]),
        None
    );
    assert_eq!(
        vendor_note_for("https://vendor.example", &["fetch('https://collector.oastify.com/c')"])
            .as_deref(),
        Some("[vendor endpoints: of the 1 distinct network host(s) referenced in the audited code, 0 match the package's declared repository/homepage domain (vendor.example)]")
    );
}

#[test]
fn registry_note_marks_young_packages_and_counts_their_history() {
    let ts = "2025-01-01T00:00:00Z";
    let this_release = "2025-01-02T00:00:00Z";
    let (_, artifact) = context_artifact(
        "does things",
        &[
            ("first_published_at", json!(ts)),
            ("published_at", json!(this_release)),
            ("version_count", json!(3)),
            ("maintainers", json!([{"name": "a"}])),
        ],
    );
    assert_eq!(
        note_for(&artifact).as_deref(),
        Some("[registry: this release shipped within the first week of the package name's existence; 3 version(s) published; 1 maintainer(s)]")
    );
}

#[test]
fn registry_note_states_established_history_plainly() {
    let ts = "2020-01-01T00:00:00Z";
    let this_release = "2025-01-01T00:00:00Z";
    let (_, artifact) = context_artifact(
        "does things",
        &[
            ("first_published_at", json!(ts)),
            ("published_at", json!(this_release)),
            ("version_count", json!(128)),
            ("maintainers", json!([{"name": "a"}, {"name": "b"}])),
        ],
    );
    let note = note_for(&artifact).unwrap();
    assert!(
        note.starts_with("[registry: package name first published 1827 days before this release; 128 versions published; 2 maintainer(s)]"),
        "{note}"
    );
}

#[test]
fn registry_note_is_absent_without_metadata_so_requests_stay_identical() {
    let (_, artifact) = context_artifact("does things", &[]);
    assert_eq!(note_for(&artifact), None);
    let (_, artifact) = context_artifact(
        "does things",
        &[
            ("first_published_at", json!("2025-01-02T00:00:00Z")),
            ("published_at", json!("2025-01-01T00:00:00Z")),
        ],
    );
    assert_eq!(note_for(&artifact), None);
}

#[test]
fn registry_note_uses_now_when_the_version_timestamp_is_missing() {
    let ts = (chrono::Utc::now() - chrono::Duration::days(2000)).to_rfc3339();
    let (_, artifact) = context_artifact(
        "does things",
        &[
            ("first_published_at", json!(ts)),
            ("version_count", json!(50)),
        ],
    );
    let note = note_for(&artifact).unwrap();
    assert!(
        note.contains("first published 2000 days before this release")
            || note.contains("first published 1999 days before this release")
            || note.contains("first published 2001 days before this release"),
        "live age: {note}"
    );
    assert!(note.contains("50 versions"));
}
