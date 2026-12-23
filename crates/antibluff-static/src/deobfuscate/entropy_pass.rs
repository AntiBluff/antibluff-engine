//! Packed / high-entropy / viewport-padded / camouflage obfuscator and compression-anomaly scans.

use super::packed::{
    detect_structural_obfuscator_markers, has_high_entropy_line_with_sink_marker,
    inspect_line_padding_and_non_ws_entropy,
};
use super::util::{
    collapse_horizontal_whitespace, collapse_zero_width_escapes, count_backslash_escape_tokens,
    count_zero_width_escape_runs, shannon_entropy,
};
use super::DeobfuscationOutput;
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn scan_packed_and_obfuscated(
    relative_path: &str,
    lower_path: &str,
    text: &str,
    is_minified_or_bundle: bool,
    out: &mut DeobfuscationOutput,
) {
    let entropy = shannon_entropy(text.as_bytes());
    let max_line_len = text.lines().map(str::len).max().unwrap_or(0);
    static OX_IDENT_RE: OnceLock<Regex> = OnceLock::new();
    let ox_re =
        OX_IDENT_RE.get_or_init(|| Regex::new(r"\b_0x[0-9a-fA-F]{2,6}\b").expect("valid regex"));
    let ox_ident_hits = ox_re.find_iter(text).count();
    let ox_count = ox_ident_hits + text.matches("var _$_").count() * 12;
    let has_ox_obfuscator =
        ox_count >= 12 && (text.len() <= 32_768 || ox_count * 1500 >= text.len());
    let has_camouflage_obfuscation = detect_structural_obfuscator_markers(lower_path, text);
    let (has_viewport_padding, max_non_ws_line_entropy, padded_line_preview) =
        inspect_line_padding_and_non_ws_entropy(text);

    let has_exec_or_decode_sink = text.contains("eval(")
        || text.contains("Function(")
        || text.contains("child_process")
        || text.contains("subprocess")
        || text.contains("os.system")
        || text.contains("fromCharCode")
        || text.contains("b64decode")
        || text.contains("fromhex")
        || text.contains("createDecipheriv")
        || text.contains("__import__");

    let escape_count = count_backslash_escape_tokens(text);
    let escape_density = if text.is_empty() {
        0.0
    } else {
        (escape_count as f64) * 4.5 / text.len() as f64
    };
    let has_dense_escape_payload = escape_count >= 64
        && escape_density >= 0.05
        && has_exec_or_decode_sink
        && !lower_path.contains("/test/")
        && !lower_path.contains("/tests/")
        && !lower_path.contains("/fixtures/");

    let (zw_escape_count, zw_run_hits) = count_zero_width_escape_runs(text);
    let has_zero_width_obfuscation = (zw_run_hits >= 4
        || (zw_escape_count >= 32 && has_exec_or_decode_sink))
        && !lower_path.contains("/test/")
        && !lower_path.contains("/tests/")
        && !lower_path.contains("/fixtures/");

    let is_jsii_bundle = (lower_path.contains("/_jsii/")
        || text.contains("Symbol.for(\"jsii.rtti\")"))
        && !has_viewport_padding
        && !has_ox_obfuscator
        && !has_camouflage_obfuscation
        && !has_zero_width_obfuscation
        && escape_count == 0;

    if !is_jsii_bundle
        && (has_viewport_padding
            || has_ox_obfuscator
            || has_camouflage_obfuscation
            || has_dense_escape_payload
            || has_zero_width_obfuscation
            || (!is_minified_or_bundle
                && has_exec_or_decode_sink
                && ((entropy > 5.70 && text.len() > 1024 && max_line_len > 2500)
                    || (max_line_len > 2000
                        && max_non_ws_line_entropy > 5.75
                        && has_high_entropy_line_with_sink_marker(text, 5.75)))))
    {
        let severity = if has_viewport_padding || has_ox_obfuscator || has_zero_width_obfuscation {
            Severity::Critical
        } else {
            Severity::High
        };
        out.findings.push(Finding {
            rule_id: "DEOBF-ENTROPY-001".to_string(),
            title: if has_viewport_padding {
                "Horizontal Whitespace Viewport-Padded Hidden Payload Detected".to_string()
            } else if has_zero_width_obfuscation {
                "Zero-Width Unicode Identifier Obfuscator Detected".to_string()
            } else if has_dense_escape_payload && !has_camouflage_obfuscation {
                "Dense Escape-Encoded String-Table Obfuscator Detected".to_string()
            } else {
                "High-Entropy Packed or Structural Code Obfuscator Detected".to_string()
            },
            description: format!(
                "File exhibits code packer / obfuscator signatures (Shannon entropy: {:.2}, max line non-ws entropy: {:.2}, max line: {} chars, viewport padding: {}, `_0x`/`_$_` count: {}, structural camouflage: {}, ASCII-concealing escape tokens: {} ({:.0}% of file), zero-width escapes: {} across {} contiguous runs).",
                entropy, max_non_ws_line_entropy, max_line_len, has_viewport_padding, ox_count, has_camouflage_obfuscation, escape_count, escape_density * 100.0, zw_escape_count, zw_run_hits
            ),
            severity,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::Deobfuscator,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(
                padded_line_preview
                    .unwrap_or_else(|| text.chars().take(220).collect()),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Inspect the unpacked/de-obfuscated code or verify why a heavily obfuscated or whitespace-padded script is included in the package."
                    .to_string(),
            ),
        });

        let collapsed = if has_zero_width_obfuscation {
            collapse_zero_width_escapes(&collapse_horizontal_whitespace(text))
        } else {
            collapse_horizontal_whitespace(text)
        };
        let code_sample = if collapsed.len() > 4000 {
            let head: String = collapsed.chars().take(2000).collect();
            let tail: String = collapsed
                .chars()
                .rev()
                .take(2000)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            format!("{}\n// ... [truncated] ...\n{}", head, tail)
        } else {
            collapsed
        };

        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("deobf-packed-{}", relative_path),
            file_path: relative_path.to_string(),
            language: "obfuscated-code".to_string(),
            trigger_reason: format!(
                "Obfuscated/packed script (file entropy {:.2}, line non-ws entropy {:.2}, viewport padding {}, _0x/_$_ count {}, camouflage {})",
                entropy, max_non_ws_line_entropy, has_viewport_padding, ox_count, has_camouflage_obfuscation
            ),
            sources: vec!["obfuscated_code".to_string()],
            sinks: vec!["dynamic_execution".to_string()],
            start_line: 1,
            end_line: text.lines().count().max(1),
            code: code_sample,
        });
    }

    if text.len() <= 32_768 {
        let weird_compress_markers: Vec<String> = [
            "setpassword(",
            "extractall(",
            "pyzipper",
            "AESZipFile",
            "lzma.decompress",
            "bz2.decompress",
            "zlib.decompress",
            "zstandard",
            "adm-zip",
            "node-stream-zip",
            "unzipper",
            "unzip -P",
            "7z x -p",
        ]
        .iter()
        .filter(|pat| text.contains(**pat))
        .map(|pat| (*pat).to_string())
        .collect();
        if !weird_compress_markers.is_empty() {
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("deobf-weird-compress-{}", relative_path),
                file_path: relative_path.to_string(),
                language: "compression-or-password-anomaly".to_string(),
                trigger_reason: format!(
                    "Observed archive password / decompression primitive(s) {:?} — verify if required by project's expected work",
                    weird_compress_markers
                ),
                sources: weird_compress_markers,
                sinks: vec!["decompression_or_archive_unlock".to_string()],
                start_line: 1,
                end_line: text.lines().count().max(1),
                code: collapse_horizontal_whitespace(text)
                    .chars()
                    .take(4000)
                    .collect(),
            });
        }
    }
}
