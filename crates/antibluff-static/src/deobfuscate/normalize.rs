//! Encoding normalization: UTF-16/32, PEP-263 codecs, XOR-PE disguise, confusable folding.

mod codecs;

use codecs::{fold_unicode_confusable_ascii, try_unwrap_python_pep263_codec};

#[derive(Debug, Clone)]
pub struct NormalizedSourceText {
    pub text: String,
    /// `Some(encoding_description)` when a code/script file was encoded in UTF-16LE/BE, UTF-32LE/BE,
    /// Python PEP-263 `unicode_escape`/`raw_unicode_escape`/`rot13`, or contained non-UTF-8 polyglot bytes.
    pub encoding_anomaly: Option<String>,
}

fn is_code_or_manifest_path(lower_path: &str) -> bool {
    lower_path.ends_with(".js")
        || lower_path.ends_with(".mjs")
        || lower_path.ends_with(".cjs")
        || lower_path.ends_with(".jsx")
        || lower_path.ends_with(".ts")
        || lower_path.ends_with(".tsx")
        || lower_path.ends_with(".py")
        || lower_path.ends_with(".pth")
        || lower_path.ends_with(".rb")
        || lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".bat")
        || lower_path.ends_with(".cmd")
        || lower_path.ends_with(".ps1")
        || lower_path.ends_with(".vbs")
        || lower_path.ends_with("package.json")
        || lower_path.ends_with("manifest.json")
}

fn try_decode_utf32(bytes: &[u8], is_code_or_manifest: bool) -> Option<NormalizedSourceText> {
    if bytes.len() < 8 {
        return None;
    }
    let (is_le, label) = if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        (true, "UTF-32LE multi-byte source encoding")
    } else if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        (false, "UTF-32BE multi-byte source encoding")
    } else {
        return None;
    };
    let text: String = bytes[4..]
        .as_chunks::<4>()
        .0
        .iter()
        .filter_map(|c| {
            let v = if is_le {
                u32::from_le_bytes([c[0], c[1], c[2], c[3]])
            } else {
                u32::from_be_bytes([c[0], c[1], c[2], c[3]])
            };
            char::from_u32(v)
        })
        .collect();
    Some(NormalizedSourceText {
        text,
        encoding_anomaly: is_code_or_manifest.then(|| label.to_string()),
    })
}

fn try_decode_utf16(bytes: &[u8], is_code_or_manifest: bool) -> Option<NormalizedSourceText> {
    let sample_len = bytes.len().min(512);
    let has_le_bom = bytes.len() >= 4 && bytes.starts_with(&[0xFF, 0xFE]);
    let has_be_bom = bytes.len() >= 4 && bytes.starts_with(&[0xFE, 0xFF]);

    let (even_nulls, odd_nulls) = if sample_len >= 16 {
        let mut en = 0usize;
        let mut on = 0usize;
        for (idx, &b) in bytes[..sample_len].iter().enumerate() {
            if b == 0 {
                if idx % 2 == 0 {
                    en += 1;
                } else {
                    on += 1;
                }
            }
        }
        (en, on)
    } else {
        (0, 0)
    };

    let pairs = (sample_len / 2).max(1);
    let is_le = has_le_bom || (odd_nulls * 100 / pairs >= 60 && even_nulls * 100 / pairs <= 10);
    let is_be =
        !is_le && (has_be_bom || (even_nulls * 100 / pairs >= 60 && odd_nulls * 100 / pairs <= 10));
    if !is_le && !is_be {
        return None;
    }

    let start = if (is_le && has_le_bom) || (is_be && has_be_bom) {
        2
    } else {
        0
    };
    let u16s: Vec<u16> = bytes[start..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if is_le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    let text = String::from_utf16_lossy(&u16s)
        .trim_start_matches('\u{feff}')
        .to_string();
    let label = if is_le {
        "UTF-16LE multi-byte source encoding (interleaved 0x00 bytes)"
    } else {
        "UTF-16BE multi-byte source encoding (interleaved 0x00 bytes)"
    };
    Some(NormalizedSourceText {
        text,
        encoding_anomaly: is_code_or_manifest.then(|| label.to_string()),
    })
}

fn try_detect_xor_pe(relative_path: &str, bytes: &[u8]) -> Option<NormalizedSourceText> {
    if bytes.len() < 256 {
        return None;
    }
    let xor_key = bytes[0] ^ b'M';
    if xor_key == 0 || (bytes[1] ^ xor_key) != b'Z' {
        return None;
    }
    let pe_off = u32::from_le_bytes([
        bytes[60] ^ xor_key,
        bytes[61] ^ xor_key,
        bytes[62] ^ xor_key,
        bytes[63] ^ xor_key,
    ]) as usize;
    if pe_off >= 64
        && pe_off + 4 <= bytes.len().min(4096)
        && (bytes[pe_off] ^ xor_key) == b'P'
        && (bytes[pe_off + 1] ^ xor_key) == b'E'
        && (bytes[pe_off + 2] ^ xor_key) == 0
        && (bytes[pe_off + 3] ^ xor_key) == 0
    {
        return Some(NormalizedSourceText {
            text: format!(
                "// Single-byte XOR (key=0x{:02x}) encrypted Windows PE executable disguised as '{}'",
                xor_key, relative_path
            ),
            encoding_anomaly: Some(format!(
                "Single-byte XOR (key=0x{:02x}) encrypted Windows PE executable disguised as source file",
                xor_key
            )),
        });
    }
    None
}

/// Universal source byte-stream normalizer:
/// 1. UTF-32LE/BE and UTF-16LE/BE (BOM or interleaved null-byte stride)
/// 2. Standard UTF-8 (plus optional Python PEP-263 codec unwrapping and confusable folding)
/// 3. Single-byte XOR encrypted PE binary disguised as a source file
/// 4. Lossless ASCII / Latin-1 fallback for code/script files containing invalid UTF-8 polyglot bytes
pub fn normalize_source_bytes(relative_path: &str, bytes: &[u8]) -> Option<NormalizedSourceText> {
    if bytes.is_empty() {
        return Some(NormalizedSourceText {
            text: String::new(),
            encoding_anomaly: None,
        });
    }

    let lower_path = relative_path.to_ascii_lowercase();
    let is_code_or_manifest = is_code_or_manifest_path(&lower_path);

    if let Some(decoded) = try_decode_utf32(bytes, is_code_or_manifest) {
        return Some(decoded);
    }
    if let Some(decoded) = try_decode_utf16(bytes, is_code_or_manifest) {
        return Some(decoded);
    }

    if let Ok(utf8_str) = std::str::from_utf8(bytes) {
        let cleaned = utf8_str.trim_start_matches('\u{feff}');
        let normalized_confusables = fold_unicode_confusable_ascii(cleaned);
        if lower_path.ends_with(".py") {
            if let Some((decoded_pep263, codec_name)) =
                try_unwrap_python_pep263_codec(&normalized_confusables)
            {
                return Some(NormalizedSourceText {
                    text: decoded_pep263,
                    encoding_anomaly: Some(format!(
                        "Python PEP-263 obfuscated source codec ('coding: {}')",
                        codec_name
                    )),
                });
            }
        }
        return Some(NormalizedSourceText {
            text: normalized_confusables,
            encoding_anomaly: None,
        });
    }

    if is_code_or_manifest {
        if let Some(pe) = try_detect_xor_pe(relative_path, bytes) {
            return Some(pe);
        }
        let printable_count = bytes
            .iter()
            .take(4096)
            .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        let sample_total = bytes.len().clamp(1, 4096);
        if printable_count * 100 / sample_total >= 55 {
            let has_binary_control_bytes = bytes
                .iter()
                .take(4096)
                .any(|&b| b < 0x09 || (b > 0x0d && b < 0x20 && b != 0x1b));
            let text: String = bytes
                .iter()
                .map(|&b| {
                    if (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') {
                        b as char
                    } else {
                        ' '
                    }
                })
                .collect();
            return Some(NormalizedSourceText {
                text,
                encoding_anomaly: has_binary_control_bytes.then(|| {
                    "Non-UTF-8 binary/Latin-1 polyglot byte stream in source code file".to_string()
                }),
            });
        }
    }

    None
}
