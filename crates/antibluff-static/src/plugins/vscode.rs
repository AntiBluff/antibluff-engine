//! VS Code / Visual Studio marketplace extension (`.vsix`) rules.
//!
//! Content-level traps for a VSIX (hollow `helloWorld` lures, self-publisher dropper packs,
//! bundled `fs@0.0.1-security`, hidden `.tmp-projections/`) are already covered by
//! [`crate::manifests::inspect_vsix_extension_anomalies`] under `MANIFEST-HOLLOW-PKG-001`.
//! This module owns the *identity* surface the marketplace adds: the triple of
//! `extension.vsixmanifest` (XML `Identity`), `extension/package.json`
//! (`name`/`version`/`publisher`), and the registry unique id the artifact was fetched under.

mod identity;
mod scripts;

use super::{read_json, root_most};
use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::ExtractedArtifact;

pub(super) fn analyze_vscode(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let pkg_file = root_most(&artifact.files, "package.json");
    let pkg_doc = pkg_file.and_then(read_json);
    let pkg_name = pkg_doc
        .as_ref()
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let pkg_publisher = pkg_doc
        .as_ref()
        .and_then(|d| d.get("publisher"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let pkg_version = pkg_doc
        .as_ref()
        .and_then(|d| d.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let vsix_identity = identity::check_identity_mismatches(
        artifact,
        pkg_file,
        &pkg_name,
        &pkg_publisher,
        &pkg_version,
        out,
    );
    identity::check_publisher_squat(pkg_file, &pkg_publisher, vsix_identity.as_ref(), out);
    scripts::check_self_install(artifact, out);
    scripts::check_auth_raw_ip(artifact, out);
}
