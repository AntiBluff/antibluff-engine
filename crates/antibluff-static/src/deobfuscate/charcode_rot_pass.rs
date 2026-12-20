//! CharCode array and ROT-N Caesar-shifted AES-GCM byte-array loader extraction.

use super::decode::{is_suspicious_decoded_content, rot_alpha};
use super::util::truncate_str;
use super::{DecodedPayload, DeobfuscationOutput};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn scan_charcode_payloads(
    relative_path: &str,
    text: &str,
    out: &mut DeobfuscationOutput,
) {
    static CHARCODE_RE: OnceLock<Regex> = OnceLock::new();
    let charcode_re = CHARCODE_RE.get_or_init(|| {
        Regex::new(r"(?:fromCharCode|bytes|chr)\s*\(\s*([0-9]{2,3}(?:\s*,\s*[0-9]{2,3}){6,})\s*\)")
            .expect("valid regex")
    });
    for (idx, line) in text.lines().enumerate() {
        if line.len() > 250_000 {
            continue;
        }
        let line_no = idx + 1;
        for caps in charcode_re.captures_iter(line) {
            let nums: Vec<u8> = caps[1]
                .split(',')
                .filter_map(|n| n.trim().parse::<u8>().ok())
                .collect();
            let Ok(decoded) = String::from_utf8(nums) else {
                continue;
            };
            if !is_suspicious_decoded_content(&decoded) {
                continue;
            }
            out.findings.push(Finding {
                rule_id: "DEOBF-CHARCODE-001".to_string(),
                title: "CharCode Array Obfuscated Payload Decoded".to_string(),
                description:
                    "Decoded a numeric character-code sequence constructing executable or network code."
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
                    "Decoded charCode sequence: '{}'",
                    truncate_str(&decoded, 180)
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Remove character-code obfuscation and inspect the constructed call."
                        .to_string(),
                ),
            });
            out.decoded_payloads.push(DecodedPayload {
                encoding_chain: "charcode-array".to_string(),
                line_number: line_no,
                original_preview: truncate_str(&caps[0], 64),
                decoded_text: decoded,
            });
        }
    }
}

pub(super) fn scan_rot_aes_loader(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    if !text.contains("charCodeAt(0)-b+n)%26+b")
        && !(text.contains("fromCharCode") && text.contains("%26"))
    {
        return;
    }
    let head = &text[..text.floor_char_boundary(text.len().min(8192))];
    let Some(open_bracket) = head.find('[') else {
        return;
    };
    let num_slice = &head[open_bracket + 1..];
    let nums: Vec<u8> = num_slice
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(600)
        .filter_map(|n| n.parse::<u8>().ok())
        .collect();
    if nums.len() < 30 {
        return;
    }
    let raw_ascii = String::from_utf8_lossy(&nums);
    for shift in 1..26u8 {
        let rotated = rot_alpha(&raw_ascii, shift);
        if rotated.contains("import(")
            || rotated.contains("require(")
            || rotated.contains("createDecipheriv")
            || rotated.contains("aes-")
            || rotated.contains("child_process")
        {
            out.findings.push(Finding {
                rule_id: "DEOBF-ROT-AES-001".to_string(),
                title: format!(
                    "ROT-{} + Byte-Array Obfuscated AES-GCM Loader Unwrapped",
                    shift
                ),
                description: format!(
                    "Unwrapped a multi-megabyte byte-array + ROT-{} Caesar cipher wrapper in '{}', revealing an embedded `node:crypto` AES-GCM encrypted stage-2 payload.",
                    shift, relative_path
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::Deobfuscator,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(1),
                evidence_snippet: Some(truncate_str(&rotated, 240)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Quarantine the package immediately; this is an encrypted multi-stage supply-chain implant."
                        .to_string(),
                ),
            });

            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("deobf-rot-{}-{}", shift, relative_path),
                file_path: relative_path.to_string(),
                language: "javascript (unwrapped ROT + AES-GCM)".to_string(),
                trigger_reason: format!(
                    "Unwrapped ROT-{} + byte-array obfuscation revealing AES-GCM stage-2 loader",
                    shift
                ),
                sources: vec![format!("rot_{}_byte_array", shift)],
                sinks: vec!["eval".to_string(), "createDecipheriv".to_string()],
                start_line: 1,
                end_line: 1,
                code: rotated,
            });
            break;
        }
    }
}
