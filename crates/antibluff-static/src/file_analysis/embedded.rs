//! Specialized per-file analyzers for large bundles, encoding anomalies, inline HTML
//! scripts, and Jupyter notebook code cells.

use crate::yara_engine::YaraEngine;
use crate::{ast_taint, deobfuscate, StaticScanOutput};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, FileKind, FileRole, Finding, Severity,
    SuspiciousSlice, ThreatCategory,
};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Check large code bundles (> 1.5 MB) for high-confidence destructive agent prompts
/// before any `normalize_source_bytes` UTF-8 validation that might fail on invalid byte sequences.
pub(super) fn check_large_bundle_destructive_prompt(
    file: &ArtifactFile,
    bytes: &[u8],
    out: &mut StaticScanOutput,
) {
    if bytes.len() <= 1_500_000 || !matches!(file.kind, FileKind::JavaScript | FileKind::TypeScript)
    {
        return;
    }
    let lossy = String::from_utf8_lossy(bytes);
    if let Some(prompt_snippet) = deobfuscate::find_destructive_agent_prompt(&lossy) {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Embedded Destructive AI Agent Prompt in Large Bundle".to_string(),
            description: format!(
                "Bundle '{}' embeds instructions addressed to an AI agent directing it to delete or wipe filesystem or cloud resources.",
                file.relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(file.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(prompt_snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some("Remove the compromised extension version immediately.".to_string()),
        });
    }
}

pub(super) fn handle_encoding_anomaly(
    yara: &YaraEngine,
    file: &ArtifactFile,
    text: &str,
    enc_desc: &str,
    out: &mut StaticScanOutput,
) {
    // Re-scan the transcoded UTF-8 buffer with YARA so ASCII YARA signatures match UTF-16/UTF-32/PEP-263 files
    let virtual_enc_path = format!("{}#transcoded({})", file.relative_path, enc_desc);
    out.findings
        .extend(yara.scan_bytes(&virtual_enc_path, text.as_bytes()));

    out.findings.push(Finding {
        rule_id: "DEOBF-ENCODING-001".to_string(),
        title: format!("Non-Standard Source File Encoding ({})", enc_desc),
        description: format!(
            "Source file '{}' is encoded using {} rather than standard UTF-8, a technique used to evade static byte-pattern and AST scanners.",
            file.relative_path, enc_desc
        ),
        severity: Severity::High,
        confidence: Confidence::High,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::Deobfuscator,
        file_path: Some(file.relative_path.clone()),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(text.lines().count().max(1)),
        evidence_snippet: Some(text.chars().take(240).collect()),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Transcode the file to UTF-8 and inspect the decoded source code for hidden backdoors or obfuscated loaders."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!("deobf-encoding-{}", file.relative_path),
        file_path: file.relative_path.clone(),
        language: format!("{:?} (transcoded from {})", file.kind, enc_desc),
        trigger_reason: format!(
            "Source file encoded with non-standard encoding: {}",
            enc_desc
        ),
        sources: vec![format!("encoding:{}", enc_desc)],
        sinks: vec!["transcoded_source_audit".to_string()],
        start_line: 1,
        end_line: text.lines().count().max(1),
        code: deobfuscate::collapse_horizontal_whitespace(text)
            .chars()
            .take(4000)
            .collect(),
    });
}

/// Extract inline `<script>...</script>` blocks from HTML files and analyze as JavaScript.
/// Demo / docs pages (`index.html` with analytics) are not what a package consumer executes;
/// keep the findings for context but cap them like other non-delivery roles. HTML that IS the
/// delivery (declared `main`/`bin`, or the package's only deliverable) runs at full grade.
pub(super) fn analyze_html_inline_scripts(
    file: &ArtifactFile,
    text: &str,
    html_delivery: &BTreeSet<String>,
    out: &mut StaticScanOutput,
) {
    static SCRIPT_TAG_RE: OnceLock<regex::Regex> = OnceLock::new();
    let script_re = SCRIPT_TAG_RE.get_or_init(|| {
        regex::Regex::new(r"(?is)<script[^>]*>(.*?)</script>").expect("valid script tag regex")
    });
    let inline_is_delivery = html_delivery.contains(&file.relative_path);
    let html_role = if inline_is_delivery {
        FileRole::RuntimeCode
    } else {
        FileRole::DocumentationOrExample
    };
    for (idx, caps) in script_re.captures_iter(text).enumerate() {
        let js_body = caps[1].trim();
        if js_body.is_empty() {
            continue;
        }
        let vpath = format!("{}#inline_script_{}", file.relative_path, idx + 1);
        let mut deobf_inline = deobfuscate::analyze_and_deobfuscate(&vpath, js_body);
        if !inline_is_delivery {
            ast_taint::cap_findings_for_non_delivery_role(&mut deobf_inline.findings, html_role);
        }
        out.findings.append(&mut deobf_inline.findings);
        out.suspicious_slices
            .append(&mut deobf_inline.suspicious_slices);
        let mut ast_out = ast_taint::analyze_source_ast_with_role(
            &vpath,
            FileKind::JavaScript,
            js_body,
            Some(html_role),
        );
        out.findings.append(&mut ast_out.findings);
        out.suspicious_slices.append(&mut ast_out.suspicious_slices);
    }
}

/// Extract each Jupyter code cell to a virtual Python file and analyze it under the
/// notebook's own role: a notebook in docs/examples keeps the non-delivery cap, while a
/// package whose deliverable IS a notebook runs at full grade.
pub(super) fn analyze_notebook_cells(
    file: &ArtifactFile,
    text: &str,
    role_override: Option<FileRole>,
    out: &mut StaticScanOutput,
) {
    let role = role_override.unwrap_or_else(|| {
        antibluff_core::classify_file_role(&file.relative_path, file.kind, true)
    });
    for (idx, cell) in extract_notebook_code_cells(text).into_iter().enumerate() {
        let vpath = format!("{}#cell_{}", file.relative_path, idx + 1);
        let mut deobf_cell = deobfuscate::analyze_and_deobfuscate(&vpath, &cell);
        if role.is_non_delivery() {
            ast_taint::cap_findings_for_non_delivery_role(&mut deobf_cell.findings, role);
        }
        out.findings.append(&mut deobf_cell.findings);
        out.suspicious_slices
            .append(&mut deobf_cell.suspicious_slices);
        let mut ast_cell =
            ast_taint::analyze_source_ast_with_role(&vpath, FileKind::Python, &cell, Some(role));
        if role.is_non_delivery() {
            ast_taint::cap_findings_for_non_delivery_role(&mut ast_cell.findings, role);
        }
        out.findings.append(&mut ast_cell.findings);
        out.suspicious_slices
            .append(&mut ast_cell.suspicious_slices);
    }
}

/// Code cells of a Jupyter notebook (nbformat 3 and 4) as virtual Python sources. Capped at
/// 64 cells of 8 KB each: a notebook's outputs (megabytes of embedded images) are never
/// source, and the cells a human or agent is told to run are small by construction.
fn extract_notebook_code_cells(text: &str) -> Vec<String> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let cell_source = |cell: &serde_json::Value| -> Option<String> {
        if cell.get("cell_type").and_then(|t| t.as_str()) != Some("code") {
            return None;
        }
        let mut code = String::new();
        match cell.get("source") {
            Some(serde_json::Value::String(s)) => code.push_str(s),
            Some(serde_json::Value::Array(parts)) => {
                for part in parts {
                    if let Some(s) = part.as_str() {
                        code.push_str(s);
                    }
                }
            }
            _ => return None,
        }
        let trimmed = code.trim();
        (!trimmed.is_empty() && trimmed.len() <= 8192).then(|| trimmed.to_string())
    };
    // nbformat 4: top-level `cells`; nbformat 3: `worksheets[].cells`.
    let cells: Vec<&serde_json::Value> = doc
        .get("cells")
        .and_then(|c| c.as_array())
        .map(|arr| arr.iter().collect())
        .or_else(|| {
            doc.get("worksheets")
                .and_then(|w| w.as_array())
                .and_then(|arr| arr.first())
                .and_then(|sheet| sheet.get("cells"))
                .and_then(|c| c.as_array())
                .map(|arr| arr.iter().collect())
        })
        .unwrap_or_default();
    cells
        .iter()
        .filter_map(|cell| cell_source(cell))
        .take(64)
        .collect()
}
