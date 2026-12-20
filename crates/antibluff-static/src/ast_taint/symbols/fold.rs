//! Syntax de-obfuscation folding: escapes, char codes, reversals, joins, and concatenations.

use super::fold_decode::fold_decode_and_unwrap;
use regex::Regex;
use std::sync::LazyLock;

static HEX_UNICODE_ESC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\\(?:x([0-9a-fA-F]{2})|u00([0-9a-fA-F]{2}))").expect("valid regex")
});
static FROM_CHARCODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:String\s*\.\s*)?fromCharCode\s*\(\s*([0-9]{1,3}(?:\s*,\s*[0-9]{1,3})+)\s*\)|bytes\s*\(\s*\[\s*([0-9]{1,3}(?:\s*,\s*[0-9]{1,3})+)\s*\]\s*\)(?:\s*\.\s*decode\s*\([^)]*\))?)")
        .expect("valid regex")
});
static PY_CHR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bchr\s*\(\s*([0-9]{1,3})\s*\)").expect("valid regex"));
static PY_REV_STR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"]([^'"\\]+)['"]\s*\[\s*::\s*-1\s*\]"#).expect("valid regex"));
static JS_REV_STR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"]([^'"\\]+)['"]\s*\.\s*split\s*\(\s*['"]['"]\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*['"]['"]\s*\)"#)
        .expect("valid regex")
});
static JS_REV_ARR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\[\s*((?:['"][^'"\\]{1,16}['"]\s*,\s*){1,64}['"][^'"\\]{1,16}['"])\s*\]\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*['"]['"]\s*\)"#)
        .expect("valid regex")
});
static ARRAY_JOIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\[\s*((?:['"][^'"\\]{1,16}['"]\s*,\s*){1,64}['"][^'"\\]{1,16}['"])\s*\]\s*\.\s*join\s*\(\s*['"]['"]\s*\)"#)
        .expect("valid regex")
});
static PY_ARRAY_JOIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"]['"]\s*\.\s*join\s*\(\s*\[\s*((?:['"][^'"\\]{1,16}['"]\s*,\s*){1,64}['"][^'"\\]{1,16}['"])\s*\]\s*\)"#)
        .expect("valid regex")
});
static CONCAT_DQ_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([^"\\]*)"\s*\+\s*"([^"\\]*)""#).expect("valid regex"));
static CONCAT_SQ_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"'([^'\\]*)'\s*\+\s*'([^'\\]*)'"#).expect("valid regex"));

/// Multi-pass fixed-point de-obfuscation and syntax normalization across all AST expressions.
pub(crate) fn fold_and_normalize_syntax(expr: &str) -> String {
    let mut out = expr.to_string();
    if out.len() > 1024 {
        return out;
    }

    // Run up to 4 fixed-point iterations so nested encodings fold inner concatenations first,
    // decode Base64 second, normalize brackets third, and unwrap `require` fourth.
    for _pass in 0..4 {
        let prev = out.clone();

        // 1. Unescape inline \xHH and \u00HH sequences
        if out.contains("\\x") || out.contains("\\u00") {
            out = HEX_UNICODE_ESC_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let hex_str = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .map(|m| m.as_str())
                        .unwrap_or("00");
                    if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                        if b.is_ascii_graphic() || b == b' ' {
                            return (b as char).to_string();
                        }
                    }
                    caps[0].to_string()
                })
                .into_owned();
        }

        // 2. Inline String.fromCharCode(...) / bytes([...]).decode() and Python chr(N)
        if out.contains("fromCharCode") || out.contains("bytes(") {
            out = FROM_CHARCODE_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let list_str = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    let bytes: Vec<u8> = list_str
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u8>().ok())
                        .collect();
                    if let Ok(s) = String::from_utf8(bytes) {
                        format!("\"{}\"", s)
                    } else {
                        caps[0].to_string()
                    }
                })
                .into_owned();
        }

        if out.contains("chr(") {
            out = PY_CHR_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    if let Ok(b) = caps[1].parse::<u8>() {
                        if b.is_ascii_graphic() || b == b' ' {
                            return format!("\"{}\"", b as char);
                        }
                    }
                    caps[0].to_string()
                })
                .into_owned();
        }

        // 3. Reversed string literals
        if out.contains("[::-1]") {
            out = PY_REV_STR_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let rev: String = caps[1].chars().rev().collect();
                    format!("\"{}\"", rev)
                })
                .into_owned();
        }

        if out.contains(".reverse()") && out.contains(".join(") {
            out = JS_REV_STR_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let rev: String = caps[1].chars().rev().collect();
                    format!("\"{}\"", rev)
                })
                .into_owned();

            out = JS_REV_ARR_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let parts: Vec<&str> = caps[1]
                        .split(',')
                        .map(|p| p.trim().trim_matches(['\'', '"']))
                        .collect();
                    let joined: String = parts.into_iter().rev().collect();
                    format!("\"{}\"", joined)
                })
                .into_owned();
        }

        // 4. Inline ['h','t','t','p'].join('') and Python ''.join(['h','t','t','p'])
        if (out.contains(".join('')") || out.contains(".join(\"\")")) && out.contains('[') {
            out = ARRAY_JOIN_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let combined: String = caps[1]
                        .split(',')
                        .map(|p| p.trim().trim_matches(['\'', '"']))
                        .collect();
                    format!("\"{}\"", combined)
                })
                .into_owned();
        }

        if (out.contains("''.join(") || out.contains("\"\".join(")) && out.contains('[') {
            out = PY_ARRAY_JOIN_RE
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let combined: String = caps[1]
                        .split(',')
                        .map(|p| p.trim().trim_matches(['\'', '"']))
                        .collect();
                    format!("\"{}\"", combined)
                })
                .into_owned();
        }

        // 5. Constant-fold adjacent string concatenations ('ht' + 'tp' -> 'http')
        if out.contains('+') && (out.contains('\'') || out.contains('"')) {
            for _ in 0..6 {
                let next_dq = CONCAT_DQ_RE.replace_all(&out, "\"$1$2\"").into_owned();
                let next_sq = CONCAT_SQ_RE.replace_all(&next_dq, "'$1$2'").into_owned();
                if next_sq == out {
                    break;
                }
                out = next_sq;
            }
        }

        out = fold_decode_and_unwrap(out);

        if out == prev {
            break;
        }
    }

    out
}
