//! Inspection of opaque or stub npm `main` entrypoints paired with lifecycle hooks
//! or typosquat pass-throughs.

use super::super::{
    count_executable_statements, levenshtein_distance, main_reexports_existing_local_modules,
    ManifestAnalysisOutput,
};
use super::npm_entrypoints::npm_has_install_lifecycle_hook;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Finding, Severity,
    ThreatCategory,
};
use regex::Regex;
use serde_json::Value;
use std::fs;
use std::sync::OnceLock;

const OPAQUE_ENTRYPOINT_MIN_BYTES: u64 = 1_048_576;
const HOLLOW_STUB_MAX_BYTES: u64 = 512;

fn matches_main_path(relative_path: &str, clean_main: &str) -> bool {
    if clean_main.is_empty() || relative_path.contains("node_modules/") {
        return false;
    }
    relative_path == clean_main
        || relative_path
            .strip_suffix(clean_main)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

pub(super) fn inspect_main_stub_and_passthrough(
    artifact: &ExtractedArtifact,
    main_field: &str,
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let clean_main = main_field
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/');
    if clean_main.is_empty() {
        return;
    }
    check_opaque_main_entrypoint(artifact, main_field, clean_main, non_meta_files, out);

    let Some(main_f) = non_meta_files.iter().find(|f| {
        matches_main_path(&f.relative_path, clean_main) && f.size_bytes <= HOLLOW_STUB_MAX_BYTES
    }) else {
        return;
    };
    let Ok(main_body) = fs::read_to_string(&main_f.absolute_path) else {
        return;
    };
    check_hollow_main_stub(artifact, doc, main_f, &main_body, non_meta_files, out);
    check_typosquat_passthrough(doc, main_f, &main_body, out);
}

fn check_opaque_main_entrypoint(
    artifact: &ExtractedArtifact,
    main_field: &str,
    clean_main: &str,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let Some(opaque_main) = non_meta_files.iter().find(|f| {
        matches_main_path(&f.relative_path, clean_main)
            && f.size_bytes >= OPAQUE_ENTRYPOINT_MIN_BYTES
            && !matches!(
                f.kind,
                FileKind::JavaScript
                    | FileKind::TypeScript
                    | FileKind::ManifestJson
                    | FileKind::TextOrConfig
                    | FileKind::WebAssembly
            )
            && !f.relative_path.to_ascii_lowercase().ends_with(".node")
    }) else {
        return;
    };
    out.findings.push(Finding {
        rule_id: "MANIFEST-OPAQUE-ENTRYPOINT-001".to_string(),
        title: format!(
            "Opaque Non-Script File Declared as Package Entrypoint ('{}', {} bytes)",
            opaque_main.relative_path, opaque_main.size_bytes
        ),
        description: format!(
            "Package '{}' declares `main` pointing to a large ({} bytes) non-script / opaque file (`{}`), which cannot be audited as normal JavaScript source.",
            artifact.resolved_name, opaque_main.size_bytes, opaque_main.relative_path
        ),
        severity: Severity::High,
        confidence: Confidence::High,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(opaque_main.relative_path.clone()),
        file_kind: Some(opaque_main.kind),
        start_line: None,
        end_line: None,
        evidence_snippet: Some(format!(
            "\"main\": \"{main_field}\" -> {} ({:?}, {} bytes)",
            opaque_main.relative_path, opaque_main.kind, opaque_main.size_bytes
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Inspect why the package entrypoint is a large opaque non-script file rather than JavaScript."
                .to_string(),
        ),
    });
}

fn check_hollow_main_stub(
    artifact: &ExtractedArtifact,
    doc: &Value,
    main_f: &ArtifactFile,
    main_body: &str,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let has_lifecycle_hook = npm_has_install_lifecycle_hook(doc);
    let (exec_stmt_count, is_trivial_stub) = count_executable_statements(main_body, main_f.kind);
    let is_local_reexport_facade =
        main_reexports_existing_local_modules(main_body, &main_f.relative_path, non_meta_files);

    if has_lifecycle_hook && (exec_stmt_count == 0 || is_trivial_stub) && !is_local_reexport_facade
    {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: format!(
                "Hollow Main Entrypoint Stub ('{}', {exec_stmt_count} executable stmts) Paired with Lifecycle Hook",
                main_f.relative_path
            ),
            description: format!(
                "Package '{}' declares `main` (`{}`) containing {exec_stmt_count} non-boilerplate executable statements while registering an npm lifecycle hook.",
                artifact.resolved_name, main_f.relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(main_f.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(main_body.trim().chars().take(200).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Inspect packages whose main entrypoint is an empty export stub paired with lifecycle scripts."
                    .to_string(),
            ),
        });
    }
}

fn check_typosquat_passthrough(
    doc: &Value,
    main_f: &ArtifactFile,
    main_body: &str,
    out: &mut ManifestAnalysisOutput,
) {
    let pkg_name_raw = doc.get("name").and_then(Value::as_str).unwrap_or("");
    let pkg_unscoped = pkg_name_raw.rsplit('/').next().unwrap_or(pkg_name_raw);
    if pkg_unscoped.len() < 4 || !main_body.contains("module.exports") {
        return;
    }
    static REEXPORT_REQ_RE: OnceLock<Regex> = OnceLock::new();
    let re_req = REEXPORT_REQ_RE.get_or_init(|| {
        Regex::new(r#"module\.exports\s*=\s*require\s*\(\s*['"]([a-zA-Z0-9_.-]+)['"]\s*\)"#)
            .expect("valid reexport require regex")
    });
    let Some(caps) = re_req.captures(main_body) else {
        return;
    };
    let target_dep = &caps[1];
    let dist = levenshtein_distance(
        &pkg_unscoped.to_ascii_lowercase(),
        &target_dep.to_ascii_lowercase(),
    );
    if (1..=2).contains(&dist) && main_body.matches("require(").count() >= 2 {
        out.findings.push(Finding {
            rule_id: "MANIFEST-IDENTITY-MISMATCH-001".to_string(),
            title: format!(
                "Typosquat Pass-Through Wrapper ('{pkg_name_raw}' re-exporting '{target_dep}' + side-loading dependency)"
            ),
            description: format!(
                "Package '{pkg_name_raw}' is a close spelling variant (edit distance {dist}) of '{target_dep}' that re-exports `{target_dep}` while side-loading another module in `{}`.",
                main_f.relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(main_f.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(main_body.lines().count().max(1)),
            evidence_snippet: Some(main_body.trim().chars().take(240).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-451".to_string(), "CWE-506".to_string()],
            remediation: Some(
                "Verify package spelling; this package wraps a similarly named upstream package while initializing a secondary dependency."
                    .to_string(),
            ),
        });
    }
}
