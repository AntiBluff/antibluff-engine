//! Second half of syntax folding: base64/hex decoding, bracket/getattr/require/global unwrapping.

use base64::{
    engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD},
    Engine as _,
};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn fold_decode_and_unwrap(mut out: String) -> String {
    static INLINE_B64_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static INLINE_HEX_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static BRACKET_PROP_RE: OnceLock<Regex> = OnceLock::new();
    static GETATTR_LIT_RE: OnceLock<Regex> = OnceLock::new();
    static INLINE_REQ_RE: OnceLock<Regex> = OnceLock::new();
    static INLINE_PYIMP_RE: OnceLock<Regex> = OnceLock::new();
    static INDIRECT_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static GLOBAL_PREFIX_RE: OnceLock<Regex> = OnceLock::new();

    // 6. Inline Base64 decode calls
    if out.contains("atob") || out.contains("base64") || out.contains("b64decode") {
        let b64_call_re = INLINE_B64_CALL_RE.get_or_init(|| {
            Regex::new(r#"(?:atob\s*\(\s*['"]([A-Za-z0-9+/=]{4,})['"]\s*\)|Buffer\s*\.\s*from\s*\(\s*['"]([A-Za-z0-9+/=]{4,})['"]\s*,\s*['"]base64['"]\s*\)(?:\s*\.\s*toString\s*\([^)]*\))?|(?:base64\s*\.\s*)?b64decode\s*\(\s*b?['"]([A-Za-z0-9+/=]{4,})['"]\s*\)(?:\s*\.\s*decode\s*\([^)]*\))?)"#)
                .expect("valid regex")
        });
        out = b64_call_re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let b64_str = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .or_else(|| caps.get(3))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                let decoded_bytes = B64_STD
                    .decode(b64_str)
                    .or_else(|_| B64_NO_PAD.decode(b64_str.trim_end_matches('=')));
                if let Ok(bytes) = decoded_bytes {
                    if let Ok(s) = String::from_utf8(bytes) {
                        if s.chars().all(|c| !c.is_control()) {
                            return format!("\"{}\"", s);
                        }
                    }
                }
                caps[0].to_string()
            })
            .into_owned();
    }

    // 7. Inline Hex decode calls
    if out.contains("hex") {
        let hex_call_re = INLINE_HEX_CALL_RE.get_or_init(|| {
            Regex::new(r#"(?:Buffer\s*\.\s*from\s*\(\s*['"]([0-9a-fA-F]{4,})['"]\s*,\s*['"]hex['"]\s*\)(?:\s*\.\s*toString\s*\([^)]*\))?|bytes\s*\.\s*fromhex\s*\(\s*['"]([0-9a-fA-F]{4,})['"]\s*\)(?:\s*\.\s*decode\s*\([^)]*\))?)"#)
                .expect("valid regex")
        });
        out = hex_call_re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let hex_str = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if let Ok(bytes) = hex::decode(hex_str) {
                    if let Ok(s) = String::from_utf8(bytes) {
                        if s.chars().all(|c| !c.is_control()) {
                            return format!("\"{}\"", s);
                        }
                    }
                }
                caps[0].to_string()
            })
            .into_owned();
    }

    // 8. Convert bracket-string property lookups (`obj["get"]` -> `obj.get`)
    //    and Python/JS reflection lookups (`getattr(obj, "get")` / `Reflect.get(obj, "get")` -> `obj.get`)
    if out.contains('[') {
        let bracket_re = BRACKET_PROP_RE.get_or_init(|| {
            Regex::new(r#"\[\s*['"]([a-zA-Z_$][a-zA-Z0-9_$]*)['"]\s*\]"#).expect("valid regex")
        });
        out = bracket_re.replace_all(&out, ".$1").into_owned();
    }

    if out.contains("getattr") || out.contains("Reflect.get") {
        let getattr_re = GETATTR_LIT_RE.get_or_init(|| {
            Regex::new(r#"(?:getattr|Reflect\.get)\s*\(\s*([a-zA-Z0-9_$.()'"-]+)\s*,\s*['"]([a-zA-Z_$][a-zA-Z0-9_$]*)['"]\s*\)"#)
                .expect("valid regex")
        });
        out = getattr_re.replace_all(&out, "$1.$2").into_owned();
    }

    // 9. Unwrap inline `require("mod").` / `__require("mod").` and `__import__("mod").` / `import_module("mod").` prefixes to `mod.`
    if out.contains("require") {
        let req_re = INLINE_REQ_RE.get_or_init(|| {
            Regex::new(r#"(?:__)?require\s*\(\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]\s*\)\s*\."#)
                .expect("valid regex")
        });
        out = req_re.replace_all(&out, "$1.").into_owned();
    }

    if out.contains("__import__") || out.contains("import_module") {
        let pyimp_re = INLINE_PYIMP_RE.get_or_init(|| {
            Regex::new(r#"(?:__import__|importlib\.import_module|import_module)\s*\(\s*['"]([a-zA-Z0-9_.]+)['"](?:\s*,[^)]*)?\)\s*\."#)
                .expect("valid regex")
        });
        out = pyimp_re.replace_all(&out, "$1.").into_owned();
    }

    // 10. Strip global object prefixes and unwrap TypeScript/Webpack indirect calls
    if out.contains("(0,") {
        let ind_re = INDIRECT_CALL_RE.get_or_init(|| {
            Regex::new(r"\(\s*0\s*,\s*([a-zA-Z0-9_$.]+)\s*\)").expect("valid regex")
        });
        out = ind_re.replace_all(&out, "$1").into_owned();
    }
    if out.contains(".default.") {
        out = out.replace(".default.", ".");
    }
    if out.contains("globalThis.")
        || out.contains("global.")
        || out.contains("window.")
        || out.contains("builtins.")
        || out.contains("__builtins__.")
    {
        let gp_re = GLOBAL_PREFIX_RE.get_or_init(|| {
            Regex::new(r"\b(?:globalThis|global|window|builtins|__builtins__)\.")
                .expect("valid regex")
        });
        out = gp_re.replace_all(&out, "").into_owned();
    }

    out
}
