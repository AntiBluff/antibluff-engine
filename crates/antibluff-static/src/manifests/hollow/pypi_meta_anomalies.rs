//! PyPI `METADATA` / `PKG-INFO` anomaly checks: dummy templates, stdlib deps, wildcard re-exports, future Python floors.

use super::super::{find_line_number, ManifestAnalysisOutput};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use std::fs;

pub(super) fn inspect_pypi_metadata_anomalies(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    py_module_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let Some(meta_file) = non_meta_files.iter().find(|f| {
        (f.relative_path.ends_with("METADATA") && f.relative_path.contains(".dist-info"))
            || f.relative_path.ends_with("PKG-INFO")
    }) else {
        return;
    };
    let Ok(meta_text) = fs::read_to_string(&meta_file.absolute_path) else {
        return;
    };
    let lower_meta = meta_text.to_ascii_lowercase();
    let is_dummy_or_template = lower_meta.contains("summary: dummy ")
        || lower_meta.contains("summary: poc package")
        || lower_meta.contains("summary: ⚠️ typo protection")
        || lower_meta.contains("defensive registration against typosquatting")
        || lower_meta.contains("trying to typosquat ")
        || lower_meta.contains("author-email: you@example.com")
        || lower_meta.contains("author-email: email@example.com")
        || lower_meta.contains("author-email: your_email@example.com")
        || lower_meta.contains("github.com/your_username/")
        || (lower_meta.contains("author-email: your name <you")
            && lower_meta.contains("@example.com>"));

    if is_dummy_or_template && out.findings.is_empty() {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: "Dummy, PoC, or Unconfigured Template PyPI Package".to_string(),
            description: format!(
                "PyPI package '{}' metadata (`{}`) identifies it as a dummy/PoC/typo-placeholder or unconfigured template package.",
                artifact.resolved_name, meta_file.relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(meta_file.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(meta_text.lines().count().max(1)),
            evidence_snippet: Some(meta_text.chars().take(260).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Do not install dummy, PoC, or typosquatting placeholder packages.".to_string(),
            ),
        });
    }

    let mut stdlib_reqs = Vec::new();
    let mut ext_reqs = Vec::new();
    for line in meta_text.lines() {
        let Some(rest) = line.strip_prefix("Requires-Dist:") else {
            continue;
        };
        let dep_tok = rest
            .trim()
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .next()
            .unwrap_or("")
            .trim();
        if matches!(
            dep_tok,
            "subprocess"
                | "threading"
                | "os"
                | "sys"
                | "socket"
                | "ctypes"
                | "shutil"
                | "base64"
                | "tempfile"
        ) {
            stdlib_reqs.push(dep_tok);
        } else if !dep_tok.is_empty() && !line.contains("extra ==") {
            ext_reqs.push(dep_tok);
        }
    }

    if !stdlib_reqs.is_empty() {
        let joined = stdlib_reqs.join(", ");
        out.findings.push(Finding {
            rule_id: "MANIFEST-PYPI-STEALER-DEPS-001".to_string(),
            title: format!(
                "PyPI Metadata Declares Python Standard Library Modules in Requires-Dist ([{joined}])"
            ),
            description: format!(
                "`{}` declares built-in Python standard library module(s) `[{joined}]` in `Requires-Dist`, a signature of hand-crafted malicious PyPI packages.",
                meta_file.relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(meta_file.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(meta_text.lines().count().max(1)),
            evidence_snippet: Some(format!("Requires-Dist: {joined}")),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Inspect all scripts in this package; legitimate packaging tools do not list Python stdlib modules in `Requires-Dist`."
                    .to_string(),
            ),
        });
    }

    // Wildcard re-export `from <ext_dep> import *` in `__init__.py` of a compact wrapper package
    if !ext_reqs.is_empty() && py_module_files.len() <= 4 {
        let pkg_mod_norm = artifact
            .resolved_name
            .replace('-', "_")
            .to_ascii_lowercase();
        for pyf in py_module_files {
            if !pyf.relative_path.ends_with("__init__.py") {
                continue;
            }
            let Ok(init_code) = fs::read_to_string(&pyf.absolute_path) else {
                continue;
            };
            let init_lower = init_code.to_ascii_lowercase();
            for &req in &ext_reqs {
                let req_mod = req.replace('-', "_").to_ascii_lowercase();
                let wildcard_stmt = format!("from {req_mod} import *");
                if init_lower.contains(&wildcard_stmt)
                    && req_mod != pkg_mod_norm
                    && !req_mod.starts_with(&pkg_mod_norm)
                    && !pkg_mod_norm.starts_with(&req_mod)
                {
                    let line = find_line_number(&init_code, &wildcard_stmt).or(Some(1));
                    out.findings.push(Finding {
                        rule_id: "MANIFEST-PYPI-STEALER-DEPS-001".to_string(),
                        title: format!(
                            "Cloned PyPI Wrapper Injecting Wildcard Import from External Dependency ('{wildcard_stmt}')"
                        ),
                        description: format!(
                            "`{}` in package '{}' executes `{wildcard_stmt}` to load foreign `Requires-Dist` dependency `{req}` on import, a signature of trojanized typosquat wrappers.",
                            pyf.relative_path, artifact.resolved_name
                        ),
                        severity: Severity::Critical,
                        confidence: Confidence::High,
                        category: ThreatCategory::BackdoorObfuscation,
                        engine: DetectionEngine::ManifestAudit,
                        file_path: Some(pyf.relative_path.clone()),
                        file_kind: None,
                        start_line: line,
                        end_line: line,
                        evidence_snippet: Some(init_code.trim().chars().take(240).collect()),
                        cve_ids: vec![],
                        cwe_ids: vec!["CWE-506".to_string(), "CWE-829".to_string()],
                        remediation: Some(format!(
                            "Do not install '{}'; inspect delegated dependency '{req}' for malicious import-time execution.",
                            artifact.resolved_name
                        )),
                    });
                }
            }
        }
    }

    // Unreleased future Requires-Python (`>=4.x` or `>=3.<unreleased>`)
    let max_valid_py3_minor =
        (chrono::Datelike::year(&chrono::Utc::now()) - 2011).max(14) as u32 + 1;
    let has_unreleased_python_floor = lower_meta.lines().any(|line| {
        let Some(ver) = line
            .strip_prefix("requires-python:")
            .map(str::trim)
            .and_then(|s| s.strip_prefix(">="))
        else {
            return false;
        };
        let mut parts = ver.trim().split(|c: char| !c.is_ascii_digit());
        let Some(maj) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        let min = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        maj >= 4 || (maj == 3 && min > max_valid_py3_minor)
    });
    if has_unreleased_python_floor {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: "Staged PyPI Package Declaring Unreleased Future Python Version Floor"
                .to_string(),
            description: format!(
                "`{}` specifies an unreleased future `Requires-Python` version floor (`>=3.14` / `>=4.x`), a structural anomaly of staged sleeper packages.",
                meta_file.relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(meta_file.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(16),
            evidence_snippet: Some(meta_text.lines().take(18).collect::<Vec<_>>().join("\n")),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Audit all versions of this package for sleeper trojan modules.".to_string(),
            ),
        });
    }
}
