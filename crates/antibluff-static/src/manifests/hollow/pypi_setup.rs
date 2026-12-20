//! PyPI `setup.py` inspection: stealer toolkits, 0-module hollow packages, self-mutating setups, and minimal stubs.

use super::super::{find_line_number, ManifestAnalysisOutput};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use std::fs;

pub(super) fn inspect_pypi_setup_py(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    py_module_files: &[&ArtifactFile],
    py_module_nonempty_bytes: u64,
    out: &mut ManifestAnalysisOutput,
) {
    let Some(setup_py) = non_meta_files
        .iter()
        .find(|f| f.relative_path.ends_with("setup.py"))
    else {
        return;
    };
    let Ok(text) = fs::read_to_string(&setup_py.absolute_path) else {
        return;
    };
    let lower = text.to_ascii_lowercase();
    let py_module_count = py_module_files.len();

    let has_cookie_stealer_dep =
        lower.contains("browser_cookie3") || lower.contains("browser-cookie3");
    let has_webhook_or_roblox_dep = lower.contains("discordwebhook")
        || lower.contains("discord-webhook")
        || lower.contains("robloxpy");

    if has_cookie_stealer_dep && has_webhook_or_roblox_dep {
        let line = find_line_number(&text, "install_requires");
        out.findings.push(Finding {
            rule_id: "MANIFEST-PYPI-STEALER-DEPS-001".to_string(),
            title: "Browser Cookie & Discord/Roblox Stealer Toolkit Dependencies Declared"
                .to_string(),
            description:
                "`setup.py` declares `browser_cookie3` alongside `discordwebhook` / `robloxpy` in `install_requires`, a signature of credential and session-cookie stealer packages."
                    .to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(setup_py.relative_path.clone()),
            file_kind: None,
            start_line: line,
            end_line: line,
            evidence_snippet: Some(text.chars().take(280).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-522".to_string()],
            remediation: Some(
                "Remove the package immediately and rotate browser sessions and Discord/Roblox tokens."
                    .to_string(),
            ),
        });
    }

    if (py_module_count == 0 || py_module_nonempty_bytes == 0) && !lower.contains("ext_modules") {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: "Hollow PyPI Package with Zero Python Modules (Typosquat / Lure)".to_string(),
            description: format!(
                "PyPI package '{}' contains `setup.py` ({} bytes) but zero non-empty importable Python module files.",
                artifact.resolved_name,
                text.len()
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(setup_py.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(text.lines().count().max(1)),
            evidence_snippet: Some(text.chars().take(260).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Verify package spelling; this package contains no library modules and acts as a typosquat or lure."
                    .to_string(),
            ),
        });
    }

    // Detect setup.py that writes/mutates files on disk during install coupled with a tiny (<=250B) stub module
    if (text.contains("mode='w'")
        || text.contains("mode=\"w\"")
        || text.contains(", 'w'")
        || text.contains(", \"w\""))
        && py_module_count <= 3
        && py_module_nonempty_bytes <= 250
    {
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: "Self-Mutating PyPI Setup Script with Minimal Stub Module".to_string(),
            description: format!(
                "PyPI package '{}' mutates local files during `setup.py` execution while shipping {py_module_nonempty_bytes} bytes of Python module code.",
                artifact.resolved_name
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(setup_py.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(text.lines().count().max(1)),
            evidence_snippet: Some(text.chars().take(260).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Do not install typosquatting or test-stub packages that mutate files during setup."
                    .to_string(),
            ),
        });
    }

    // Detect minimal deliverable Python module stubs (<= 65 bytes of actual module code outside setup.py)
    if out.findings.is_empty()
        && py_module_count > 0
        && py_module_count <= 2
        && py_module_nonempty_bytes > 0
        && py_module_nonempty_bytes <= 65
    {
        let first_mod = &py_module_files[0];
        let mod_body = fs::read_to_string(&first_mod.absolute_path).unwrap_or_default();
        out.findings.push(Finding {
            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
            title: format!(
                "Minimal PyPI Deliverable Module Stub ({py_module_nonempty_bytes} Bytes in '{}')",
                first_mod.relative_path
            ),
            description: format!(
                "PyPI package '{}' ships only {py_module_nonempty_bytes} bytes of deliverable Python module code (`{}`) outside `setup.py`, a signature of typosquatting or delegated dependency loaders.",
                artifact.resolved_name, first_mod.relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(first_mod.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(mod_body.trim().chars().take(200).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Inspect the stub module and declared `install_requires` dependencies for typosquatting or payload delegation."
                    .to_string(),
            ),
        });
    }
}
