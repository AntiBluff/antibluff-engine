//! Minimal deliverable stub checks and undeclared macOS `.app` bundle checks.

use super::super::{count_executable_statements, ManifestAnalysisOutput};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, Ecosystem, ExtractedArtifact, Finding, Severity,
    ThreatCategory,
};
use std::fs;

pub(super) fn inspect_minimal_deliverable_stubs(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    code_or_bin_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let has_any_types = non_meta_files
        .iter()
        .any(|f| f.relative_path.ends_with(".d.ts"));
    let has_license_file = non_meta_files
        .iter()
        .any(|f| f.relative_path.to_ascii_lowercase().contains("license") && f.size_bytes > 0);
    let has_large_json_db = non_meta_files.iter().any(|f| {
        f.relative_path.ends_with(".json")
            && !f.relative_path.ends_with("package.json")
            && f.size_bytes > 4096
    });
    let deliverable_code_files: Vec<_> = code_or_bin_files
        .iter()
        .copied()
        .filter(|f| !f.relative_path.ends_with("setup.py"))
        .collect();
    let deliverable_bytes: u64 = deliverable_code_files.iter().map(|f| f.size_bytes).sum();

    let already_graded_hollow = out
        .findings
        .iter()
        .any(|f| f.rule_id == "MANIFEST-HOLLOW-PKG-001");

    if already_graded_hollow
        || deliverable_code_files.is_empty()
        || deliverable_code_files.len() > 3
        || has_any_types
        || has_large_json_db
        || deliverable_bytes > 2500
    {
        return;
    }

    let mut total_exec_stmts = 0usize;
    let mut all_trivial = true;
    for f in &deliverable_code_files {
        if let Ok(body) = fs::read_to_string(&f.absolute_path) {
            let (stmts, trivial) = count_executable_statements(&body, f.kind);
            total_exec_stmts += stmts;
            if !trivial {
                all_trivial = false;
            }
        } else {
            all_trivial = false;
        }
    }

    if !((deliverable_bytes <= 135 && !has_license_file) || (total_exec_stmts <= 4 && all_trivial))
    {
        return;
    }

    let first_code_path = deliverable_code_files[0].relative_path.clone();
    let snippet = fs::read_to_string(&deliverable_code_files[0].absolute_path).unwrap_or_default();
    let is_omz_plugin = artifact.target.ecosystem == Ecosystem::OhMyZsh;
    out.findings.push(Finding {
        rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
        title: format!(
            "Minimal Typosquat / Placeholder Stub Package ({total_exec_stmts} Executable Stmts, {deliverable_bytes}B)"
        ),
        description: format!(
            "Package '{}' contains only {total_exec_stmts} non-boilerplate executable statement(s) ({deliverable_bytes} bytes) across {} deliverable file(s) (`{first_code_path}`), a structural signature of typosquatting, pass-through delegation, or dependency-confusion PoC stubs.{}",
            artifact.resolved_name,
            deliverable_code_files.len(),
            if is_omz_plugin {
                " For an Oh My Zsh plugin this minimal alias/handler shape is normal anatomy: the plugin is sourced into every interactive shell and its behavior is judged by the zsh source rules."
            } else {
                ""
            }
        ),
        severity: if is_omz_plugin {
            Severity::Medium
        } else {
            Severity::High
        },
        confidence: if is_omz_plugin {
            Confidence::Medium
        } else {
            Confidence::High
        },
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(first_code_path),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(1),
        evidence_snippet: Some(snippet.trim().chars().take(200).collect()),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-829".to_string()],
        remediation: Some(
            "Verify package spelling and namespace; this package contains only a minimal placeholder or pass-through stub."
                .to_string(),
        ),
    });
}

pub(super) fn inspect_npm_app_bundle(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let Some(pkg_json_file) = non_meta_files
        .iter()
        .filter(|f| {
            f.relative_path.ends_with("package.json") && !f.relative_path.contains("/node_modules/")
        })
        .min_by_key(|f| (f.relative_path.matches('/').count(), f.relative_path.len()))
    else {
        return;
    };
    let has_app_bundle = non_meta_files
        .iter()
        .any(|f| f.relative_path.contains(".app/Contents/MacOS/"));
    if !has_app_bundle {
        return;
    }
    let undeclared_bundle = fs::read_to_string(&pkg_json_file.absolute_path).is_ok_and(|t| {
        !(t.contains("\"os\"") || t.contains("\"cpu\"") || t.contains("\"optionalDependencies\""))
    });
    if undeclared_bundle {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: "macOS Application Bundle Shipped Inside npm Package".to_string(),
            description: format!(
                "Package '{}' ships a full macOS application bundle (`*.app/Contents/MacOS/`) without declaring the platform-binary wrapper fields (`os`/`cpu`/`optionalDependencies`) that legitimate binary-distribution packages use. An installed GUI application executes outside the package's declared module surface.",
                artifact.resolved_name
            ),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(pkg_json_file.relative_path.clone()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(
                "app/Contents/MacOS/ Mach-O bundle inside an npm package".to_string(),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Verify why an npm package installs a macOS application bundle; run binary decompilation on the Mach-O payload."
                    .to_string(),
            ),
        });
    }
}
