//! Cross-file payload decryption / staging -> dynamic execution check.

use super::super::AstAnalysisOutput;
use super::summary::FileModuleSummary;
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

pub(super) fn check_cross_file_rce(
    importer: &FileModuleSummary,
    target: &FileModuleSummary,
    out: &mut AstAnalysisOutput,
) {
    let importer_has_rce_both =
        !importer.transforms_decode.is_empty() && !importer.sinks_exec.is_empty();
    let target_has_rce_both = !target.transforms_decode.is_empty() && !target.sinks_exec.is_empty();
    let is_setup_to_local_mod = importer.relative_path.ends_with("setup.py")
        && (!target.sinks_exec.is_empty() || !target.fs_mutations.is_empty())
        && (!target.transforms_decode.is_empty()
            || target.sinks_exec.contains("com.apple.quarantine")
            || target.sinks_exec.contains("ctypes.windll"));

    if !((!importer_has_rce_both && !target_has_rce_both) || is_setup_to_local_mod) {
        return;
    }

    let mut combined_decodes: Vec<String> = importer
        .transforms_decode
        .iter()
        .chain(target.transforms_decode.iter())
        .filter(|d| {
            *d == "createDecipheriv"
                || *d == "xattr -d"
                || *d == "xattr -cr"
                || d.starts_with("vector_sim:DECODE_TRANSFORM")
        })
        .cloned()
        .collect();
    if is_setup_to_local_mod {
        for m in &target.fs_mutations {
            combined_decodes.push(m.clone());
        }
    }
    let combined_execs: Vec<String> = importer
        .sinks_exec
        .iter()
        .chain(target.sinks_exec.iter())
        .filter(|s| {
            *s == "new Function("
                || *s == "Function("
                || (is_setup_to_local_mod
                    && (*s == "subprocess.Popen"
                        || *s == "subprocess.run"
                        || *s == "com.apple.quarantine"
                        || *s == "ctypes.windll"))
        })
        .cloned()
        .collect();

    let has_exact_dec = combined_decodes
        .iter()
        .any(|d| !d.starts_with("vector_sim:"));
    let has_exact_exec = combined_execs.iter().any(|d| !d.starts_with("vector_sim:"));
    // Exact tiers required on both sides; setup.py -> local module staging keeps
    // Critical because it executes at install time, other cross-file pairs are High.
    if !(has_exact_dec && has_exact_exec) {
        return;
    }

    let sev = if is_setup_to_local_mod {
        Severity::Critical
    } else {
        Severity::High
    };
    out.findings.push(Finding {
        rule_id: "AST-TAINT-RCE-001".to_string(),
        title: format!(
            "Cross-File Payload Decryption/Decoding Flowing to Dynamic Execution ('{}' -> '{}')",
            importer.relative_path, target.relative_path
        ),
        description: format!(
            "Cross-file module flow between '{}' and '{}' combines payload decryption/decoding [{}] with dynamic code execution [{}].",
            importer.relative_path,
            target.relative_path,
            combined_decodes.join(", "),
            combined_execs.join(", ")
        ),
        severity: sev,
        confidence: Confidence::High,
        category: ThreatCategory::RemoteControlC2,
        engine: DetectionEngine::AstTaint,
        file_path: Some(importer.relative_path.clone()),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(1),
        evidence_snippet: Some(format!(
            "{} imports {} -> decode={:?}, exec={:?}",
            importer.relative_path,
            target.relative_path,
            combined_decodes,
            combined_execs
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-94".to_string(), "CWE-506".to_string()],
        remediation: Some(
            "Inspect both modules to verify why decrypted or decoded data is passed into dynamic code execution."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-crossfile-rce-{}-{}",
            importer.relative_path, target.relative_path
        ),
        file_path: importer.relative_path.clone(),
        language: importer.language.clone(),
        trigger_reason: format!(
            "Cross-file taint flow: '{}' imports '{}' combining decryption/decoding and dynamic execution",
            importer.relative_path, target.relative_path
        ),
        sources: combined_decodes,
        sinks: combined_execs,
        start_line: 1,
        end_line: 1,
        code: format!(
            "// Importer ({}):\n{}\n\n// Imported Module ({}):\n{}",
            importer.relative_path,
            importer.code_preview,
            target.relative_path,
            target.code_preview
        ),
    });
}
