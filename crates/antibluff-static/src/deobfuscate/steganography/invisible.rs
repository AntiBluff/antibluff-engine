//! Invisible Unicode Tag character and Variation Selector steganography checks.

use crate::deobfuscate::util::truncate_str;
use crate::deobfuscate::DecodedPayload;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn check_tag_chars_line(
    relative_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
) {
    let tag_chars: Vec<char> = line
        .chars()
        .filter(|&c| ('\u{E0001}'..='\u{E007F}').contains(&c))
        .collect();
    if tag_chars.len() < 8 {
        return;
    }
    let decoded_tag_text: String = tag_chars
        .iter()
        .filter_map(|&c| {
            let ascii = (c as u32).saturating_sub(0xE0000);
            if (0x20..=0x7E).contains(&ascii) || ascii == 0x0A {
                char::from_u32(ascii)
            } else {
                None
            }
        })
        .collect();
    let is_flag_emoji_seq = decoded_tag_text.contains("gbeng")
        || decoded_tag_text.contains("gbsct")
        || decoded_tag_text.contains("gbwls");
    if is_flag_emoji_seq || (!decoded_tag_text.contains(' ') && tag_chars.len() < 20) {
        return;
    }
    findings.push(Finding {
        rule_id: "DEOBF-STEGO-001".to_string(),
        title: "Invisible Unicode Tag Character Steganography".to_string(),
        description: format!(
            "Line contains {} invisible Unicode Tag characters (U+E0001..U+E007F) encoding hidden instructions/payload: '{}'",
            tag_chars.len(),
            truncate_str(&decoded_tag_text, 160)
        ),
        severity: Severity::Critical,
        confidence: Confidence::High,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::Deobfuscator,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: Some(line_no),
        end_line: Some(line_no),
        evidence_snippet: Some(format!(
            "Decoded {} Unicode Tag chars on line {}: '{}'",
            tag_chars.len(),
            line_no,
            truncate_str(&decoded_tag_text, 180)
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Remove invisible Unicode Tag characters and audit the decoded hidden text.".to_string(),
        ),
    });
    if !decoded_tag_text.is_empty() {
        decoded_payloads.push(DecodedPayload {
            encoding_chain: "unicode-tag-chars".to_string(),
            line_number: line_no,
            original_preview: format!("<{} unicode tag chars>", tag_chars.len()),
            decoded_text: decoded_tag_text,
        });
    }
}

pub(super) fn check_variation_selectors_line(
    relative_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<Finding>,
) {
    static CONTIGUOUS_VS_RE: OnceLock<Regex> = OnceLock::new();
    let contiguous_vs_re = CONTIGUOUS_VS_RE.get_or_init(|| {
        Regex::new(r"[\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}]{6,}").expect("valid regex")
    });
    let supp_vs_count = line
        .chars()
        .filter(|&c| ('\u{E0100}'..='\u{E01EF}').contains(&c))
        .count();
    if supp_vs_count < 6 && !contiguous_vs_re.is_match(line) {
        return;
    }
    let total_vs = supp_vs_count
        + line
            .chars()
            .filter(|&c| ('\u{FE00}'..='\u{FE0F}').contains(&c))
            .count();
    findings.push(Finding {
        rule_id: "DEOBF-STEGO-001".to_string(),
        title: "Invisible Unicode Variation Selector Steganography".to_string(),
        description: format!(
            "Line contains {} contiguous/supplementary invisible Unicode Variation Selector codepoints, a technique used by supply-chain malware to encode hidden payloads inside empty-looking strings.",
            total_vs
        ),
        severity: Severity::Critical,
        confidence: Confidence::High,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::Deobfuscator,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: Some(line_no),
        end_line: Some(line_no),
        evidence_snippet: Some(format!(
            "{} invisible variation selector characters on line {}",
            total_vs, line_no
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Decode the variation selector byte stream and remove the file.".to_string(),
        ),
    });
}

pub(super) fn check_zero_width_runs_line(
    relative_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<Finding>,
) {
    let is_zw = |c: char| {
        matches!(
            c,
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
        )
    };
    let mut total_zw = 0usize;
    let mut cur_run = 0usize;
    let mut max_run = 0usize;
    let mut runs_3_plus = 0usize;

    for ch in line.chars() {
        if is_zw(ch) {
            total_zw += 1;
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            if cur_run >= 3 {
                runs_3_plus += 1;
            }
            cur_run = 0;
        }
    }
    if cur_run >= 3 {
        runs_3_plus += 1;
    }

    // Legitimate emoji ZWJ sequences and Persian/Indic ZWNJ place a single zero-width character
    // between two script characters, never 3+ consecutive zero-width codepoints.
    if max_run < 12 && runs_3_plus < 4 {
        return;
    }

    findings.push(Finding {
        rule_id: "DEOBF-STEGO-001".to_string(),
        title: "Invisible Zero-Width Unicode Steganography or Identifier Obfuscation".to_string(),
        description: format!(
            "Line contains {} raw invisible zero-width Unicode characters (max contiguous run: {}, runs of 3+: {}), a technique used to hide payloads or obfuscate identifiers.",
            total_zw, max_run, runs_3_plus
        ),
        severity: Severity::Critical,
        confidence: Confidence::High,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::Deobfuscator,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: Some(line_no),
        end_line: Some(line_no),
        evidence_snippet: Some(format!(
            "{} raw zero-width characters on line {} (max contiguous run {}, {} runs >= 3)",
            total_zw, line_no, max_run, runs_3_plus
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Inspect and remove hidden zero-width Unicode sequences from the source file."
                .to_string(),
        ),
    });
}
