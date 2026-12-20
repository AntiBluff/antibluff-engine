//! Trojan Source Bidirectional Unicode Control Character detection (CVE-2021-42574).

use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Whether every BiDi control character on the line sits inside a string / template literal
/// whose only other content is template interpolation (`` `\u{202e}${str}` ``, `'\u{202e}'`).
/// Such a literal is bidi *data* the program emits, not source text being reordered.
pub fn bidi_control_is_isolated_string_literal(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut saw_control = false;
    while i < chars.len() {
        let c = chars[i];
        if matches!(c, '`' | '\'' | '"') {
            let quote = c;
            let mut j = i + 1;
            let mut content_has_control = false;
            let mut content_is_clean = true;
            while j < chars.len() && chars[j] != quote {
                if chars[j] == '\\' {
                    j += 2;
                    content_is_clean = false;
                    continue;
                }
                if is_bidi_control(chars[j]) {
                    content_has_control = true;
                } else if quote == '`' && chars[j] == '$' && chars.get(j + 1) == Some(&'{') {
                    let mut depth = 0;
                    while j < chars.len() {
                        if chars[j] == '{' {
                            depth += 1;
                        } else if chars[j] == '}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        j += 1;
                    }
                } else if !chars[j].is_whitespace() {
                    content_is_clean = false;
                }
                j += 1;
            }
            if content_has_control {
                saw_control = true;
                if !content_is_clean {
                    return false;
                }
            }
            i = j + 1;
            continue;
        }
        if is_bidi_control(c) {
            return false;
        }
        i += 1;
    }
    saw_control
}

pub(super) fn check_bidi_trojan_line(
    relative_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<Finding>,
) {
    if line.len() > 500
        || relative_path.contains("test_naughty_strings")
        || line.contains("\\u202")
        || line.contains("\\u206")
        || line.contains("[\\u")
    {
        return;
    }
    let override_count = line
        .chars()
        .filter(|&c| matches!(c, '\u{202A}'..='\u{202B}' | '\u{202D}'..='\u{202E}' | '\u{2066}'..='\u{2068}'))
        .count();
    let pop_count = line
        .chars()
        .filter(|&c| matches!(c, '\u{202C}' | '\u{2069}'))
        .count();
    if override_count == 0 || override_count == pop_count {
        return;
    }

    let is_isolated_literal = bidi_control_is_isolated_string_literal(line);
    let lower = relative_path.to_ascii_lowercase();
    let is_rtl_helper_path = [
        "i18n",
        "locale",
        "/intl/",
        "rtl",
        "bidi",
        "unicode",
        "pseudoloc",
    ]
    .iter()
    .any(|m| lower.contains(m));

    let (severity, confidence, note) = if is_isolated_literal || is_rtl_helper_path {
        (
            Severity::High,
            Confidence::Medium,
            " The control character is isolated inside a string literal or an i18n/RTL helper module, which is the usual shape of intentional bidi text handling rather than disguised code.",
        )
    } else {
        (Severity::Critical, Confidence::High, "")
    };
    findings.push(Finding {
        rule_id: "DEOBF-TROJAN-001".to_string(),
        title: "Trojan Source Bidirectional Unicode Control Character".to_string(),
        description: format!(
            "Detected unbalanced Unicode BiDi override characters (CVE-2021-42574) which visually reorder source code to disguise backdoors during human review.{}",
            note
        ),
        severity,
        confidence,
        category: ThreatCategory::BackdoorObfuscation,
        engine: DetectionEngine::Deobfuscator,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: Some(line_no),
        end_line: Some(line_no),
        evidence_snippet: Some(format!(
            "Line {} contains unbalanced BiDi control characters",
            line_no
        )),
        cve_ids: vec!["CVE-2021-42574".to_string()],
        cwe_ids: vec!["CWE-94".to_string()],
        remediation: Some(
            "Strip all bidirectional Unicode control characters and inspect the underlying byte stream."
                .to_string(),
        ),
    });
}
