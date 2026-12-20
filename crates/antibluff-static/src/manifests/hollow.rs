//! Hollow / identity / contentless-shell / stealer-toolkit package analysis.

mod archive_checks;
mod concealment;
mod ide_config;
mod minimal_stubs;
mod name_squats;
mod npm_entrypoints;
mod npm_identity;
mod npm_main_stub;
mod npm_stubs;
mod pypi_meta_anomalies;
mod pypi_setup;
mod pypi_wheel;

pub(super) use npm_entrypoints::{
    npm_declared_code_entrypoint_missing, npm_has_install_lifecycle_hook,
};

use super::*;
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, FileKind, Finding, Severity, ThreatCategory,
};
use serde_json::Value;
use std::fs;

/// Detect hollow / broken-entrypoint namespace-squatting packages and stealer-toolkit dependency declarations.
pub fn analyze_hollow_or_stealer_package(artifact: &ExtractedArtifact) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();

    archive_checks::check_nested_archive_anomalies(artifact, &mut out);

    let registry_promises_content =
        archive_checks::registry_release_promises_content(&artifact.metadata);

    let has_dataset_pkg_info = artifact.files.iter().any(|f| {
        let fname = f
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or(&f.relative_path);
        fname.starts_with("package_info-") && fname.ends_with(".json")
    });
    let has_sources_init_py = artifact.files.iter().any(|f| {
        f.relative_path.ends_with("/sources/__init__.py")
            || f.relative_path == "sources/__init__.py"
    });
    let non_meta_files: Vec<_> = artifact
        .files
        .iter()
        .filter(|f| {
            let rel = f.relative_path.as_str();
            if has_dataset_pkg_info
                && !has_sources_init_py
                && (rel.contains("/sources/") || rel.starts_with("sources/"))
            {
                return false;
            }
            let fname = rel.rsplit('/').next().unwrap_or(rel);
            !(fname.starts_with("package_info-") && fname.ends_with(".json"))
        })
        .collect();

    if non_meta_files.is_empty() {
        if registry_promises_content {
            out.findings
                .push(archive_checks::extract_incomplete_finding(
                    &artifact.resolved_name,
                    "zero deliverable files",
                ));
            return out;
        }
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: "Empty Package Archive (Zero Deliverable Files)".to_string(),
            description:
                "Package archive contains zero deliverable files: a dependency-confusion placeholder, a metapackage, or an archive whose entries exceeded extraction limits. Nothing executes, so this is an anomaly rather than evidence of malicious behavior."
                    .to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: None,
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some("0 deliverable files in package archive".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Do not install empty placeholder packages; verify the intended package name and registry namespace."
                    .to_string(),
            ),
        });
        return out;
    }

    archive_checks::check_unexpected_containers(artifact, &non_meta_files, &mut out);
    concealment::check_masqueraded_archives(&non_meta_files, &mut out);
    concealment::check_js_bytecode_blobs(artifact, &non_meta_files, &mut out);

    let code_or_bin_files: Vec<_> = non_meta_files
        .iter()
        .copied()
        .filter(|f| {
            f.size_bytes > 0
                && matches!(
                    f.kind,
                    FileKind::JavaScript
                        | FileKind::TypeScript
                        | FileKind::Python
                        | FileKind::Ruby
                        | FileKind::Lua
                        | FileKind::Shell
                        | FileKind::NativeMachO
                        | FileKind::NativeElf
                        | FileKind::NativePe
                        | FileKind::WebAssembly
                )
        })
        .collect();
    let code_or_bin_count = code_or_bin_files.len();

    if let Some(pkg_json_file) = non_meta_files
        .iter()
        .filter(|f| {
            f.relative_path.ends_with("package.json") && !f.relative_path.contains("/node_modules/")
        })
        .min_by_key(|f| (f.relative_path.matches('/').count(), f.relative_path.len()))
    {
        if let Ok(raw_text) = fs::read_to_string(&pkg_json_file.absolute_path) {
            let text = raw_text.trim_start_matches('\u{feff}');
            if let Ok(doc) = serde_json::from_str::<Value>(text) {
                npm_stubs::inspect_npm_package_stubs(
                    artifact,
                    &pkg_json_file.relative_path,
                    text,
                    &doc,
                    &non_meta_files,
                    code_or_bin_count,
                    registry_promises_content,
                    &mut out,
                );
                npm_identity::inspect_npm_identity_and_special_mains(
                    artifact,
                    &pkg_json_file.relative_path,
                    text,
                    &doc,
                    &non_meta_files,
                    &mut out,
                );
            }
        }
    }

    let py_module_files: Vec<_> = non_meta_files
        .iter()
        .copied()
        .filter(|f| f.kind == FileKind::Python && !f.relative_path.ends_with("setup.py"))
        .collect();
    let py_module_nonempty_bytes: u64 = py_module_files.iter().map(|f| f.size_bytes).sum();

    pypi_setup::inspect_pypi_setup_py(
        artifact,
        &non_meta_files,
        &py_module_files,
        py_module_nonempty_bytes,
        &mut out,
    );
    pypi_wheel::inspect_pypi_wheel_and_entrypoints(
        artifact,
        &non_meta_files,
        &py_module_files,
        py_module_nonempty_bytes,
        code_or_bin_count,
        &mut out,
    );

    let is_vsix_archive = non_meta_files.iter().any(|f| {
        f.relative_path.ends_with("extension.vsixmanifest")
            || f.relative_path == ".vsixmanifest"
            || f.relative_path.starts_with("extension/")
            || f.relative_path.contains("/extension/")
    });
    ide_config::inspect_ide_config_overrides(artifact, &non_meta_files, is_vsix_archive, &mut out);
    pypi_meta_anomalies::inspect_pypi_metadata_anomalies(
        artifact,
        &non_meta_files,
        &py_module_files,
        &mut out,
    );
    inspect_pyc_bytecode_anomalies(&non_meta_files, &mut out);
    if is_vsix_archive {
        inspect_vsix_extension_anomalies(&non_meta_files, &mut out);
    }
    verify_relative_module_imports(&non_meta_files, &py_module_files, &mut out);
    minimal_stubs::inspect_minimal_deliverable_stubs(
        artifact,
        &non_meta_files,
        &code_or_bin_files,
        &mut out,
    );
    name_squats::inspect_name_squats_and_pypi_ns(artifact, &non_meta_files, &mut out);
    minimal_stubs::inspect_npm_app_bundle(artifact, &non_meta_files, &mut out);

    archive_checks::ensure_fallback_slice(&non_meta_files, &mut out);
    out
}
