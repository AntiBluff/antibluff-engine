//! Binary archive masquerading and compiled JS/V8 bytecode blob checks.

use super::super::ManifestAnalysisOutput;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Finding, Severity,
    SuspiciousSlice, ThreatCategory,
};
use std::fs;

/// Binary archive masquerading as a source/config file.
pub(super) fn check_masqueraded_archives(
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    for f in non_meta_files {
        if f.kind != FileKind::Archive {
            continue;
        }
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.contains("/node_modules/") || lower.contains("/test/") || lower.contains("/tests/")
        {
            continue;
        }
        let ext = lower.rsplit('.').next().unwrap_or("");
        let is_declared_source_or_config = matches!(
            ext,
            "js" | "mjs"
                | "cjs"
                | "jsx"
                | "ts"
                | "tsx"
                | "py"
                | "rb"
                | "sh"
                | "bash"
                | "zsh"
                | "ps1"
                | "vbs"
                | "bat"
                | "cmd"
                | "json"
                | "yaml"
                | "yml"
                | "toml"
                | "txt"
                | "md"
                | "html"
                | "htm"
                | "cfg"
                | "ini"
        );
        if !is_declared_source_or_config {
            continue;
        }
        let preview = fs::read(&f.absolute_path)
            .map(|bytes| String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).into_owned())
            .unwrap_or_default();
        out.findings.push(Finding {
            rule_id: "MANIFEST-ARCHIVE-MASQUERADE-001".to_string(),
            title: format!(
                "Binary Archive Masquerading as Source/Config File ('{}')",
                f.relative_path
            ),
            description: format!(
                "File '{}' ({} bytes) is declared as a `.{ext}` source/config file but its content magic is a binary archive (ar/deb, zip, gzip, or xz). Dropper campaigns hide Linux packages or compressed payloads behind text extensions — sometimes behind a JS/Python comment prefix so text tooling sees a comment — so no source-level parser or AST analysis can inspect what actually ships.",
                f.relative_path, f.size_bytes
            ),
            severity: Severity::High,
            confidence: Confidence::Medium,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(f.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(preview.chars().take(220).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Quarantine the package and unpack the masqueraded archive offline to inspect its payload."
                    .to_string(),
            ),
        });
        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("archive-masquerade-{}", f.relative_path),
            file_path: f.relative_path.clone(),
            language: "archive-masquerade".to_string(),
            trigger_reason: format!(
                "Archive-content file '{}' carries a `.{ext}` extension ({} bytes)",
                f.relative_path, f.size_bytes
            ),
            sources: vec![f.relative_path.clone()],
            sinks: vec!["masqueraded_archive".to_string()],
            start_line: 1,
            end_line: 1,
            code: preview.chars().take(600).collect(),
        });
    }
}

/// Compiled V8/JS bytecode blobs shipped without source (`.jsc` + a bytecode loader).
pub(super) fn check_js_bytecode_blobs(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let Some(blob) = non_meta_files.iter().find(|f| {
        f.relative_path.to_ascii_lowercase().ends_with(".jsc") && f.size_bytes >= 64 * 1024
    }) else {
        return;
    };
    let declares_bytenode = non_meta_files.iter().any(|f| {
        f.relative_path.ends_with("package.json")
            && !f.relative_path.contains("/node_modules/")
            && fs::read_to_string(&f.absolute_path).is_ok_and(|t| t.contains("bytenode"))
    });
    let references_bytecode_loader = declares_bytenode
        || non_meta_files.iter().any(|f| {
            matches!(f.kind, FileKind::JavaScript | FileKind::TypeScript)
                && f.size_bytes <= 262_144
                && fs::read_to_string(&f.absolute_path)
                    .is_ok_and(|t| t.contains("bytenode") || t.contains(".jsc"))
        });
    if !references_bytecode_loader {
        return;
    }
    out.findings.push(Finding {
        rule_id: "MANIFEST-JS-BYTECODE-BLOB-001".to_string(),
        title: format!(
            "Compiled JavaScript/V8 Bytecode Blob Shipped Without Source ('{}')",
            blob.relative_path
        ),
        description: format!(
            "Package '{}' ships a compiled bytecode blob '{}' ({} bytes) and references a bytecode loader (`bytenode` / `.jsc`). The blob executes with full Node privileges while every source-level audit sees only the loader stub — the same concealment technique as Python `.pyc` tampering.",
            artifact.resolved_name, blob.relative_path, blob.size_bytes
        ),
        severity: Severity::High,
        confidence: Confidence::Medium,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(blob.relative_path.clone()),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(1),
        evidence_snippet: Some(format!(
            "{} ({} bytes, SHA-256: {})",
            blob.relative_path, blob.size_bytes, blob.sha256
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Require the published source for the bytecode blob, or decompile the V8 bytecode before accepting the package."
                .to_string(),
        ),
    });
    out.suspicious_slices.push(SuspiciousSlice {
        id: format!("js-bytecode-blob-{}", blob.relative_path),
        file_path: blob.relative_path.clone(),
        language: "js-bytecode".to_string(),
        trigger_reason: format!(
            "Bytecode blob '{}' ({} bytes) loaded via bytenode-style loader",
            blob.relative_path, blob.size_bytes
        ),
        sources: vec![blob.relative_path.clone()],
        sinks: vec!["v8_bytecode_execution".to_string()],
        start_line: 1,
        end_line: 1,
        code: format!(
            "// Package '{}' executes compiled bytecode '{}' ({} bytes, SHA-256: {}) without shipping source.",
            artifact.resolved_name, blob.relative_path, blob.size_bytes, blob.sha256
        ),
    });
}
