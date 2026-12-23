//! Unicode steganography: BiDi Trojan-Source, invisible Tag chars, variation selectors, ANSI/OSC.

mod bidi;
mod invisible;

#[cfg(test)]
pub(super) use bidi::bidi_control_is_isolated_string_literal;

use super::util::truncate_str;
use super::DecodedPayload;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

pub(super) fn detect_unicode_steganography(
    relative_path: &str,
    text: &str,
    is_minified_or_bundle: bool,
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
) {
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;

        // 1. ANSI / OSC Terminal Escape Sequence Injection (e.g. `\x1b]633;E;cat ...`)
        if line.contains("\x1b]633;E;") || line.contains("\x1b]52;") {
            findings.push(Finding {
                rule_id: "DEOBF-STEGO-001".to_string(),
                title: "ANSI / OSC Terminal Escape Sequence Command Injection".to_string(),
                description:
                    "Detected an embedded terminal OSC escape sequence (`\\x1b]633;E;...` or `\\x1b]52;...`) capable of injecting shell commands or manipulating terminal clipboard state when viewed."
                        .to_string(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::Deobfuscator,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(truncate_str(line, 200)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-150".to_string()],
                remediation: Some(
                    "Strip all terminal control/OSC escape sequences from the file.".to_string(),
                ),
            });
        }

        // 2. Trojan Source Bidirectional Unicode Control Characters
        if !is_minified_or_bundle {
            bidi::check_bidi_trojan_line(relative_path, line, line_no, findings);
        }

        // 3. Invisible Unicode Tag Characters (U+E0001..U+E007F)
        invisible::check_tag_chars_line(relative_path, line, line_no, findings, decoded_payloads);

        // 4. Invisible Variation Selector steganography
        invisible::check_variation_selectors_line(relative_path, line, line_no, findings);

        // 5. Raw zero-width character steganography / identifier obfuscation
        invisible::check_zero_width_runs_line(relative_path, line, line_no, findings);
    }
}
