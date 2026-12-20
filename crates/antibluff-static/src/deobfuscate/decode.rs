//! Multi-layer base64 decode and decode-near-exec content gates.

use super::*;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD};

pub(super) fn unwrap_multi_layer_base64(input: &str, max_depth: usize) -> Option<(String, String)> {
    let mut current = input.trim().to_string();
    let mut layers = 0;

    while layers < max_depth {
        let trimmed = current.trim();
        let decoded_res = BASE64_STD
            .decode(trimmed)
            .or_else(|_| BASE64_NO_PAD.decode(trimmed.trim_end_matches('=')));
        let Ok(bytes) = decoded_res else {
            break;
        };
        if bytes.len() < 12 {
            break;
        }
        // Check if mostly printable UTF-8 (or UTF-16LE PowerShell/script strings with interleaved 0x00 bytes)
        let text = if let Ok(utf8_txt) = String::from_utf8(bytes.clone()) {
            utf8_txt
        } else if bytes.len() >= 24 && bytes.len() % 2 == 0 {
            let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
            if odd_zeros * 100 / (bytes.len() / 2) >= 75 {
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                break;
            }
        } else {
            break;
        };
        let printable_ratio = text
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            .count() as f64
            / (text.chars().count().max(1) as f64);
        if printable_ratio < 0.85 {
            break;
        }
        current = text;
        layers += 1;
    }

    if layers > 0 {
        Some((format!("base64(x{})", layers), current))
    } else {
        None
    }
}

pub(super) fn is_high_confidence_decoded_payload(decoded: &str) -> bool {
    let lower = decoded.trim().to_ascii_lowercase();
    if lower.starts_with("<svg")
        || lower.starts_with("<?xml")
        || lower.contains("http://www.w3.org/2000/svg")
    {
        return false;
    }
    if lower.starts_with("/*!")
        && !lower.contains("eval(")
        && !lower.contains("child_process")
        && !lower.contains("/bin/sh")
    {
        return false;
    }
    const HIGH_CONF_INDICATORS: &[&str] = &[
        "/bin/sh",
        "/bin/bash",
        "cmd.exe",
        "powershell",
        "child_process",
        "subprocess",
        "os.system",
        "eval(",
        "eval \"$az$bz",
        "__import__",
        "b64decode",
        "process.env",
        ".ssh/",
        ".aws/",
        "curl ",
        "wget ",
        "/dev/tcp/",
        ".oast",
        "webhook.site",
        "discord.com/api/webhooks",
        "api.telegram.org/bot",
    ];
    HIGH_CONF_INDICATORS.iter().any(|ind| lower.contains(ind))
}

pub(super) fn is_suspicious_decoded_content(decoded: &str) -> bool {
    let lower = decoded.trim().to_ascii_lowercase();
    if lower.starts_with("<svg")
        || lower.starts_with("<?xml")
        || lower.contains("http://www.w3.org/2000/svg")
        || lower.contains("-----begin certificate-----")
        || lower.contains("http://example.com")
        || lower.contains("https://example.com")
        || lower.contains("http://exam")
        || lower.contains("microsoft.com/pkiops/")
    {
        return false;
    }
    const INDICATORS: &[&str] = &[
        "http://",
        "https://",
        "ws://",
        "wss://",
        "/bin/sh",
        "/bin/bash",
        "cmd.exe",
        "powershell",
        "child_process",
        "subprocess",
        "os.system",
        "eval(",
        "eval \"$az$bz",
        "exec(",
        ".exec",
        "__import__",
        "builtins",
        "compile(",
        "globals(",
        "getattr(",
        "zlib",
        "decompress",
        "marshal",
        "lzma",
        "fernet",
        "function(",
        "process.env",
        ".ssh/",
        ".aws/",
        "curl ",
        "wget ",
        "socket",
        "connect(",
        "chrome.cookies",
        "document.cookie",
        "localstorage",
        "/dev/tcp/",
        "wallet connect",
        "\"solana\"",
        "privatekey",
        "mnemonic",
        "eth_sendtransaction",
    ];
    INDICATORS.iter().any(|ind| lower.contains(ind))
}

pub(super) fn rot_alpha(s: &str, shift: u8) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                (((c as u8 - b'A' + shift) % 26) + b'A') as char
            } else if c.is_ascii_lowercase() {
                (((c as u8 - b'a' + shift) % 26) + b'a') as char
            } else {
                c
            }
        })
        .collect()
}

/// Detect structural Python/JS obfuscators that evade simple entropy thresholds:
/// - Explicit obfuscator headers (`__obfuscator__`, `__VareObfuscator__`, `Hyperion`, `BlankOBF`, `pyarmor`)
/// - Camouflaged illusion identifiers (`DOoDooooDOOo...`, `llIIIllIllII...`, `Oooo0O0oOo0O...`)
/// - Dynamic reflection chains (`globals()['\x65\x76\x61\x6c']`, `getattr(__import__(...))`)
pub(super) fn decode_exec_substitution_in_window(text: &str) -> bool {
    const WINDOW: usize = 600;
    const EXECUTORS: &[&str] = &["exec(", "eval("];
    const SUBSTITUTIONS: &[&str] = &[
        ".replace(\"__",
        ".replace('__",
        "for x in [x for x in",
        "eval(compile(",
        "exec(compile(",
    ];
    for marker in ["b64decode(", "codecs.decode("] {
        let mut from = 0;
        while let Some(pos) = text[from..].find(marker) {
            let at = from + pos;
            let start = text.floor_char_boundary(at.saturating_sub(WINDOW));
            let end = text.floor_char_boundary((at + WINDOW).min(text.len()));
            let window = &text[start..end];
            if EXECUTORS.iter().any(|e| window.contains(e))
                && SUBSTITUTIONS.iter().any(|s| window.contains(s))
            {
                return true;
            }
            from = at + marker.len();
        }
    }
    false
}
