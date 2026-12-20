//! Shared byte/text helpers: entropy, escape counting, bundle-path heuristics.

use regex::Regex;

pub(super) fn is_base64_alphabet(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

/// True when `text` contains `min` consecutive bytes accepted by `class`. Newlines and other
/// rejected bytes break the run, matching a per-line regex search.
pub(super) fn text_has_byte_run(text: &str, min: usize, class: impl Fn(u8) -> bool) -> bool {
    let mut run = 0usize;
    for byte in text.bytes() {
        if class(byte) {
            run += 1;
            if run >= min {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Compute Shannon entropy (0.0 to 8.0 bits/byte) of a byte slice.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Count `\uXXXX` / `\xXX` escape tokens that encode an **ASCII-range** character
/// (`< 0x80`). String-table obfuscators escape plain ASCII identifiers and keywords
/// (`\u0066\u0072\u006f\u006d` = "from") purely to defeat pattern matching, which keeps raw
/// byte entropy LOW on purpose — the token count, not the entropy, exposes them. JS
/// minifiers and i18n data files legitimately escape only non-ASCII characters, so they
/// count zero here and never trip the density rule.
pub fn count_backslash_escape_tokens(text: &str) -> usize {
    let b = text.as_bytes();
    let hex_val = |bytes: &[u8]| -> Option<u32> {
        let mut v: u32 = 0;
        for &c in bytes {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            v = v * 16 + d as u32;
        }
        Some(v)
    };
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'\\' && (b[i + 1] == b'u' || b[i + 1] == b'x') {
            let is_concealing_ascii_escape = if b[i + 1] == b'u' && i + 6 <= b.len() {
                hex_val(&b[i + 2..i + 6]).is_some_and(|v| v < 0x80)
            } else if b[i + 1] == b'x' && i + 4 <= b.len() {
                hex_val(&b[i + 2..i + 4]).is_some_and(|v| v < 0x80)
            } else {
                false
            };
            if is_concealing_ascii_escape {
                n += 1;
            }
            i += if b[i + 1] == b'u' { 6 } else { 4 };
        } else {
            i += 1;
        }
    }
    n
}

/// Run entropy analysis, Trojan Source / invisible Unicode steganography detection,
/// and multi-layer payload decoding (Base64, Hex, CharCode arrays, single-byte XOR).
/// Content-hashed bundler output (`7829.c69d7d0d6e853408727a.js`, `vendor-d2eb5610.003c8cc6.js`,
/// `chunk-ABC123.js`, `main.a1b2c3d4.min.js`) or an explicitly named vendor bundle.
pub fn is_hashed_or_vendor_bundle_path(relative_path: &str) -> bool {
    let lower = relative_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if fname.starts_with("vendor")
        || fname.contains(".vendor.")
        || fname.starts_with("chunk-")
        || fname.starts_with("chunk.")
    {
        return true;
    }
    // any dot- or dash-separated segment that is a hex run of >= 8 chars
    fname
        .trim_end_matches(".js")
        .trim_end_matches(".mjs")
        .trim_end_matches(".min")
        .split(['.', '-', '_'])
        .any(|seg| seg.len() >= 8 && seg.chars().all(|c| c.is_ascii_hexdigit()))
}

pub(super) fn truncate_str(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let t: String = s.chars().take(max_len).collect();
        format!("{}...", t)
    }
}

pub fn collapse_horizontal_whitespace(text: &str) -> String {
    static WS_RUN_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let ws_re = WS_RUN_RE.get_or_init(|| Regex::new(r"[ \t]{16,}").unwrap());
    ws_re
        .replace_all(text, " /* [whitespace padding] */ ")
        .into_owned()
}
