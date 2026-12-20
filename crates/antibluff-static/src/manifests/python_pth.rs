//! PyPI `.pth` startup persistence rules.

use super::*;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

/// Analyze Python `.pth` startup hook files (which execute any line starting with `import ` on every Python launch).
pub fn analyze_python_pth(relative_path: &str, text: &str) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    if crate::ast_taint::is_benign_python_pth(relative_path, text) {
        return out;
    }
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("import ") || trimmed.starts_with("import\t") {
            let has_suspicious_pth_primitive = trimmed.contains("exec")
                || trimmed.contains("eval")
                || trimmed.contains("subprocess")
                || trimmed.contains("base64")
                || trimmed.contains("b64decode")
                || trimmed.contains("fromhex")
                || trimmed.contains("urllib")
                || trimmed.contains("requests")
                || trimmed.contains("socket")
                || trimmed.contains("http")
                || trimmed.contains("os.system")
                || trimmed.contains("os.popen")
                || trimmed.contains("spawn")
                || trimmed.contains("__import__('os')")
                || trimmed.contains("__import__(\"os\")");
            if has_suspicious_pth_primitive {
                out.findings.push(Finding {
                    rule_id: "MANIFEST-PYPI-PTH-001".to_string(),
                    title: "Executable Python `.pth` Startup Persistence Hook".to_string(),
                    description:
                        "Python `.pth` file contains inline executable statements (`import ...; ...`) that run automatically every time the Python interpreter starts on the host."
                            .to_string(),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    category: ThreatCategory::Persistence,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(relative_path.to_string()),
                    file_kind: None,
                    start_line: Some(idx + 1),
                    end_line: Some(idx + 1),
                    evidence_snippet: Some(trimmed.chars().take(240).collect()),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-506".to_string()],
                    remediation: Some(
                        "Remove executable statements from `.pth` files immediately."
                            .to_string(),
                    ),
                });
            }
        }
    }
    out
}
