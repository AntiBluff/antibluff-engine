//! Per-file static analysis pipeline: YARA, encoding normalization, de-obfuscation,
//! manifest rules, and AST taint dispatch for a single artifact file.

mod embedded;
mod filters;

use super::skill_files::{
    analyze_ai_skill_or_mcp_file, analyze_claude_settings, is_claude_settings_path,
};
use super::{ast_taint, deobfuscate, manifests};
use crate::{StaticAnalyzer, StaticScanOutput};
use antibluff_core::{ArtifactFile, FileRole};
use std::collections::BTreeSet;
use std::fs;

impl StaticAnalyzer {
    pub(crate) fn analyze_single_file_with_hooks(
        &self,
        file: &ArtifactFile,
        lifecycle_hook_scripts: &BTreeSet<String>,
        html_delivery: &BTreeSet<String>,
    ) -> StaticScanOutput {
        let role_override = lifecycle_hook_scripts
            .contains(&file.relative_path)
            .then_some(FileRole::InstallHook);
        let mut out = StaticScanOutput::default();
        // AppleDouble sidecar (`._foo.py`): Finder metadata, not source. Python never imports it.
        let file_name = file
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or(file.relative_path.as_str());
        if file_name.starts_with("._") {
            return out;
        }
        let Ok(bytes) = fs::read(&file.absolute_path) else {
            return out;
        };

        // 1. Run YARA rules on raw bytes (skipping Markdown/text/manpage documentation files so docs mentioning `~/.npmrc` don't trigger code rules)
        let lower_rel = file.relative_path.to_ascii_lowercase();
        if !filters::is_doc_file(&lower_rel) {
            let mut yara_findings = self.inner.yara.scan_bytes(&file.relative_path, &bytes);
            // A signature hit in a CI config, test fixture, or release script describes code
            // that package consumers never run; cap it exactly like AST/deobfuscation findings.
            let role = role_override.unwrap_or_else(|| {
                antibluff_core::classify_file_role(&file.relative_path, file.kind, true)
            });
            if role.is_non_delivery() {
                ast_taint::cap_findings_for_non_delivery_role(&mut yara_findings, role);
            }
            out.findings.extend(yara_findings);
        }

        embedded::check_large_bundle_destructive_prompt(file, &bytes, &mut out);

        // Check AI Skill / MCP files early before any `/references/` or `/models/` bailouts
        if filters::is_early_skill_or_mcp_file(&lower_rel) {
            if let Ok(raw_str) = std::str::from_utf8(&bytes) {
                analyze_ai_skill_or_mcp_file(&file.relative_path, raw_str, &mut out);
                if !out.findings.is_empty() {
                    return out;
                }
            }
        }

        if filters::should_skip_text_analysis(file, &lower_rel, bytes.len()) {
            return out;
        }

        let Some(norm) = deobfuscate::normalize_source_bytes(&file.relative_path, &bytes) else {
            return out;
        };
        let text = norm.text;

        if let Some(ref enc_desc) = norm.encoding_anomaly {
            embedded::handle_encoding_anomaly(&self.inner.yara, file, &text, enc_desc, &mut out);
        }

        // 2. Ecosystem manifest & startup hook checks
        if lower_rel.ends_with("package.json") {
            let mut m = manifests::analyze_package_json(&file.relative_path, &text);
            out.findings.append(&mut m.findings);
            out.suspicious_slices.append(&mut m.suspicious_slices);
        } else if lower_rel.ends_with("manifest.json") {
            let mut m = manifests::analyze_extension_manifest(&file.relative_path, &text);
            out.findings.append(&mut m.findings);
            out.suspicious_slices.append(&mut m.suspicious_slices);
        } else if lower_rel.ends_with(".pth") {
            let mut m = manifests::analyze_python_pth(&file.relative_path, &text);
            out.findings.append(&mut m.findings);
            out.suspicious_slices.append(&mut m.suspicious_slices);
        } else if is_claude_settings_path(&lower_rel) {
            let mut claude_out = StaticScanOutput::default();
            analyze_claude_settings(&file.relative_path, &text, &mut claude_out);
            let role = role_override.unwrap_or_else(|| {
                antibluff_core::classify_file_role(
                    &file.relative_path,
                    antibluff_core::FileKind::TextOrConfig,
                    true,
                )
            });
            if role.is_non_delivery() {
                ast_taint::cap_findings_for_non_delivery_role(&mut claude_out.findings, role);
            }
            out.findings.append(&mut claude_out.findings);
            out.suspicious_slices
                .append(&mut claude_out.suspicious_slices);
        }

        // 3. Multi-layer de-obfuscation + re-scanning decoded buffers with YARA & AST
        let mut deobf = deobfuscate::analyze_and_deobfuscate(&file.relative_path, &text);
        // Encoded fixtures inside test/doc/example trees (`test_v2parser.py` hex blobs) are
        // expected; cap them the same way AST findings are capped for non-delivery roles.
        {
            let role = role_override.unwrap_or_else(|| {
                antibluff_core::classify_file_role(&file.relative_path, file.kind, true)
            });
            if role.is_non_delivery() {
                ast_taint::cap_findings_for_non_delivery_role(&mut deobf.findings, role);
            }
        }
        out.findings.append(&mut deobf.findings);
        out.suspicious_slices.append(&mut deobf.suspicious_slices);

        for decoded in &deobf.decoded_payloads {
            let virtual_path = format!(
                "{}#decoded({},line:{})",
                file.relative_path, decoded.encoding_chain, decoded.line_number
            );
            out.findings.extend(
                self.inner
                    .yara
                    .scan_bytes(&virtual_path, decoded.decoded_text.as_bytes()),
            );
            // Do not re-run full AST taint on raw `unicode-escape` transcoded files (like `core-js/postinstall.js`
            // containing `\u001B` ANSI color escapes) unless the decoded text reveals `\u00` obfuscated `process.env` or `http` strings!
            let is_obf_unicode_escape = decoded.encoding_chain.starts_with("unicode-escape")
                && (decoded.decoded_text.contains("https://")
                    || decoded.decoded_text.contains("http://"))
                && (decoded.decoded_text.contains("process.env")
                    || decoded.decoded_text.contains("axios")
                    || decoded.decoded_text.contains("fetch("));
            if (!decoded.encoding_chain.starts_with("unicode-escape") || is_obf_unicode_escape)
                && filters::is_ast_supported_kind(file.kind)
            {
                let mut decoded_ast =
                    ast_taint::analyze_source_ast(&virtual_path, file.kind, &decoded.decoded_text);
                out.findings.append(&mut decoded_ast.findings);
                out.suspicious_slices
                    .append(&mut decoded_ast.suspicious_slices);
            }
        }

        // 4. Tree-sitter AST source-to-sink taint analysis
        if filters::is_ast_supported_kind(file.kind) {
            let mut ast_out = ast_taint::analyze_source_ast_with_role(
                &file.relative_path,
                file.kind,
                &text,
                role_override,
            );
            out.findings.append(&mut ast_out.findings);
            out.suspicious_slices.append(&mut ast_out.suspicious_slices);
        } else if lower_rel.ends_with(".html") || lower_rel.ends_with(".htm") {
            embedded::analyze_html_inline_scripts(file, &text, html_delivery, &mut out);
        } else if lower_rel.ends_with(".ipynb") {
            embedded::analyze_notebook_cells(file, &text, role_override, &mut out);
        } else if filters::is_skill_or_mcp_file(&lower_rel) {
            analyze_ai_skill_or_mcp_file(&file.relative_path, &text, &mut out);
        }

        out
    }
}
