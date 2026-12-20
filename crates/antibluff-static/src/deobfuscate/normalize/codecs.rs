//! Python PEP-263 codec unwrapping and Unicode NFKC confusable identifier folding.

use crate::deobfuscate::decode::rot_alpha;
use regex::Regex;
use std::sync::OnceLock;

/// Detect and unwrap Python PEP-263 `# -*- coding: <codec> -*-` obfuscation codecs
/// (`unicode_escape`, `raw_unicode_escape`, `rot13`, `rot_13`).
pub(super) fn try_unwrap_python_pep263_codec(text: &str) -> Option<(String, String)> {
    static PEP263_RE: OnceLock<Regex> = OnceLock::new();
    let re = PEP263_RE.get_or_init(|| {
        Regex::new(r"(?i)^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)").expect("valid regex")
    });

    let mut matched_codec: Option<String> = None;
    for l in text.lines().take(2) {
        if let Some(caps) = re.captures(l) {
            matched_codec = Some(caps[1].to_ascii_lowercase());
            break;
        }
    }

    let codec = matched_codec?;
    let body = text
        .lines()
        .skip_while(|l| re.is_match(l))
        .collect::<Vec<_>>()
        .join("\n");

    if matches!(
        codec.as_str(),
        "unicode_escape" | "raw_unicode_escape" | "unicode-escape"
    ) {
        static ESC_RE: OnceLock<Regex> = OnceLock::new();
        let esc_re = ESC_RE.get_or_init(|| {
            Regex::new(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))").expect("valid regex")
        });
        let unescaped = esc_re
            .replace_all(&body, |caps: &regex::Captures<'_>| {
                let hex_str = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("20");
                if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        return ch.to_string();
                    }
                }
                caps[0].to_string()
            })
            .into_owned();
        return Some((unescaped, codec));
    }

    if matches!(codec.as_str(), "rot13" | "rot_13" | "rot-13") {
        let rotated = rot_alpha(&body, 13);
        return Some((rotated, codec));
    }

    None
}

/// Fold Unicode NFKC mathematical / fullwidth alphanumeric characters (`ℯ𝓍ℯ𝒸`, `ｅｖａｌ`, `𝐢𝐦𝐩𝐨𝐫𝐭`)
/// used in Python/Ruby/JS identifier homoglyph evasion (PEP-3131) back to canonical ASCII.
pub(super) fn fold_unicode_confusable_ascii(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let has_math_or_fullwidth = input.chars().any(|c| {
        matches!(
            c as u32,
            0x2100..=0x214F | 0xFF01..=0xFF5E | 0x1D400..=0x1D7FF
        )
    });
    if !has_math_or_fullwidth {
        return input.to_string();
    }
    input.chars().map(map_math_or_fullwidth_char).collect()
}

fn map_math_or_fullwidth_char(c: char) -> char {
    let u = c as u32;
    if (0xFF01..=0xFF5E).contains(&u) {
        return char::from_u32(u - 0xFEE0).unwrap_or(c);
    }
    match u {
        0x212F => return 'e',
        0x210A => return 'g',
        0x2113 => return 'l',
        0x2134 => return 'o',
        0x210E => return 'h',
        0x2110 => return 'I',
        0x2112 => return 'L',
        0x211B => return 'R',
        0x212C => return 'B',
        0x2130 => return 'E',
        0x2131 => return 'F',
        0x2133 => return 'M',
        _ => {}
    }
    if (0x1D400..=0x1D6A3).contains(&u) {
        let offset = u - 0x1D400;
        let idx = offset % 52;
        return if idx < 26 {
            (b'A' + idx as u8) as char
        } else {
            (b'a' + (idx - 26) as u8) as char
        };
    }
    if (0x1D7CE..=0x1D7FF).contains(&u) {
        let d = (u - 0x1D7CE) % 10;
        return (b'0' + d as u8) as char;
    }
    c
}
