//! Multi-layer Base64 and Hex-escape / raw-hex literal payload extraction.

use super::decode::{
    is_high_confidence_decoded_payload, is_suspicious_decoded_content, unwrap_multi_layer_base64,
};
use super::util::{is_base64_alphabet, text_has_byte_run, truncate_str};
use super::{DecodedPayload, DeobfuscationOutput};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn scan_base64_payloads(
    relative_path: &str,
    lower_path: &str,
    text: &str,
    is_minified_or_bundle: bool,
    out: &mut DeobfuscationOutput,
) {
    static B64_RE: OnceLock<Regex> = OnceLock::new();
    let b64_re =
        B64_RE.get_or_init(|| Regex::new(r#"([A-Za-z0-9+/]{32,}={0,2})"#).expect("valid regex"));
    let is_example_or_test_path = lower_path.contains("/examples/")
        || lower_path.starts_with("examples/")
        || lower_path.contains("/test/")
        || lower_path.contains("/tests/");
    if !text_has_byte_run(text, 32, is_base64_alphabet) {
        return;
    }
    for (idx, line) in text.lines().enumerate() {
        if line.len() > 250_000
            || line.contains("sourceMappingURL=")
            || line.contains("data:image/")
            || line.contains("data:font/")
            || line.contains("data:application/json;base64,")
            || is_example_or_test_path
        {
            continue;
        }
        let line_no = idx + 1;
        for caps in b64_re.captures_iter(line) {
            let candidate = &caps[1];
            let Some((chain, decoded)) = unwrap_multi_layer_base64(candidate, 3) else {
                continue;
            };
            let is_susp = if is_minified_or_bundle && chain == "base64(x1)" {
                is_high_confidence_decoded_payload(&decoded)
            } else {
                is_suspicious_decoded_content(&decoded)
            };
            if !is_susp {
                continue;
            }
            let preview = truncate_str(candidate, 64);
            out.findings.push(Finding {
                rule_id: "DEOBF-B64-001".to_string(),
                title: format!("Obfuscated Payload Decoded ({})", chain),
                description:
                    "Decoded an encoded string literal containing executable commands, network URLs, or sensitive environment/credential references."
                        .to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::Deobfuscator,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(format!(
                    "Encoded: '{}' -> Decoded: '{}'",
                    preview,
                    truncate_str(&decoded, 180)
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Audit the decoded payload and its execution sink immediately.".to_string(),
                ),
            });

            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("deobf-b64-{}-{}", relative_path, line_no),
                file_path: relative_path.to_string(),
                language: "decoded-payload".to_string(),
                trigger_reason: format!("Decoded {} obfuscated payload", chain),
                sources: vec![chain.clone()],
                sinks: vec!["decoded_payload".to_string()],
                start_line: line_no,
                end_line: line_no,
                code: format!(
                    "// Original line {}:\n{}\n\n// Decoded ({}):\n{}",
                    line_no,
                    truncate_str(line.trim(), 300),
                    chain,
                    decoded
                ),
            });

            out.decoded_payloads.push(DecodedPayload {
                encoding_chain: chain,
                line_number: line_no,
                original_preview: preview,
                decoded_text: decoded,
            });
        }
    }
}

pub(super) fn scan_hex_payloads(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    static HEX_ESCAPE_RE: OnceLock<Regex> = OnceLock::new();
    static RAW_HEX_LIT_RE: OnceLock<Regex> = OnceLock::new();
    let hex_escape_re = HEX_ESCAPE_RE
        .get_or_init(|| Regex::new(r"(?:\\x[0-9a-fA-F]{2}){4,}").expect("valid regex"));
    let raw_hex_lit_re = RAW_HEX_LIT_RE
        .get_or_init(|| Regex::new(r#"['"]([0-9a-fA-F]{16,})['"]"#).expect("valid regex"));
    let scan_hex = text.contains("\\x") || text_has_byte_run(text, 16, |b| b.is_ascii_hexdigit());
    if !scan_hex {
        return;
    }
    for (idx, line) in text.lines().enumerate() {
        if line.len() > 250_000 {
            continue;
        }
        let line_no = idx + 1;
        for mat in hex_escape_re.find_iter(line) {
            let raw_hex: String = mat.as_str().replace("\\x", "");
            let Ok(bytes) = hex::decode(&raw_hex) else {
                continue;
            };
            let Ok(decoded) = String::from_utf8(bytes) else {
                continue;
            };
            if !is_suspicious_decoded_content(&decoded) {
                continue;
            }
            out.findings.push(Finding {
                rule_id: "DEOBF-HEX-001".to_string(),
                title: "Hex-Escaped Suspicious Payload Decoded".to_string(),
                description:
                    "Unwrapped a hex-escaped string literal containing shell commands, network endpoints, or dynamic execution primitives."
                        .to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::Deobfuscator,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(format!(
                    "Hex: '{}' -> Decoded: '{}'",
                    truncate_str(mat.as_str(), 64),
                    truncate_str(&decoded, 180)
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Review the decoded hex payload for hidden backdoors or C2 URLs.".to_string(),
                ),
            });
            out.decoded_payloads.push(DecodedPayload {
                encoding_chain: "hex-escape".to_string(),
                line_number: line_no,
                original_preview: truncate_str(mat.as_str(), 64),
                decoded_text: decoded,
            });
        }

        for caps in raw_hex_lit_re.captures_iter(line) {
            let hex_candidate = &caps[1];
            if hex_candidate.len() % 2 != 0 {
                continue;
            }
            let Ok(bytes) = hex::decode(hex_candidate) else {
                continue;
            };
            let Ok(decoded) = String::from_utf8(bytes) else {
                continue;
            };
            if !is_suspicious_decoded_content(&decoded) {
                continue;
            }
            out.findings.push(Finding {
                rule_id: "DEOBF-HEX-001".to_string(),
                title: "Hex-Encoded C2 / Command String Literal Decoded".to_string(),
                description:
                    "Decoded a raw hex string literal containing a network URL, command, or execution primitive."
                        .to_string(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::Deobfuscator,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(format!(
                    "Hex: '{}' -> Decoded: '{}'",
                    truncate_str(hex_candidate, 64),
                    truncate_str(&decoded, 180)
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Audit the decoded hex endpoint/command and surrounding execution logic."
                        .to_string(),
                ),
            });
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("deobf-hex-{}-{}", relative_path, line_no),
                file_path: relative_path.to_string(),
                language: "decoded-hex".to_string(),
                trigger_reason: "Decoded raw hex string literal to URL/command".to_string(),
                sources: vec!["hex_literal".to_string()],
                sinks: vec![decoded.clone()],
                start_line: line_no,
                end_line: line_no,
                code: format!(
                    "// File {} (around line {}):\n{}\n\n// Decoded hex literal:\n{}",
                    relative_path,
                    line_no,
                    truncate_str(text, 1500),
                    decoded
                ),
            });
            out.decoded_payloads.push(DecodedPayload {
                encoding_chain: "raw-hex".to_string(),
                line_number: line_no,
                original_preview: truncate_str(hex_candidate, 64),
                decoded_text: decoded,
            });
        }
    }
}
