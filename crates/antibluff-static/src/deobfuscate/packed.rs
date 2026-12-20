//! Packed / structural obfuscator markers and per-line entropy corroboration.

use super::*;
use regex::Regex;

pub(super) fn detect_structural_obfuscator_markers(lower_path: &str, text: &str) -> bool {
    // Obfuscator product headers only count when paired with the loader that actually executes
    // the protected payload in this file; the header string alone also appears in the obfuscator
    // tools themselves, their docs, and in detection code.
    // PyArmor output always starts with `__pyarmor__(__name__, __file__, b'...')`; the bare name
    // also appears in PyArmor's own tooling and in templates, so require the call-with-bytes shape.
    static PYARMOR_LOADER_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let pyarmor_loader = PYARMOR_LOADER_RE.get_or_init(|| {
        Regex::new(r#"__pyarmor__\s*\(\s*__name__\s*,\s*__file__\s*,\s*b['"]"#).unwrap()
    });
    let has_obfuscator_header = text.contains("__obfuscator__")
        || text.contains("__VareObfuscator__")
        || text.contains("BlankOBF")
        || pyarmor_loader.is_match(text);
    let has_runtime_loader = text.contains("exec(")
        || text.contains("eval(")
        || text.contains("marshal.loads")
        || text.contains("__import__(")
        || text.contains("pyarmor_runtime")
        || text.contains("pytransform");
    if (has_obfuscator_header && has_runtime_loader)
        || text.contains("globals()['\\x")
        || text.contains("globals()[\"\\x")
        || text.contains("Object['\\u00")
        || text.contains("Object[\"\\u00")
        || text.contains("Object['\\x")
        || text.contains("Object[\"\\x")
        || text.contains("global['r']=require")
        || text.contains("global[\"r\"]=require")
        || text.contains("var _$_")
        || (text.contains("eval(function(p,a,c,k,e,")
            && !lower_path.contains("unpacker")
            && !lower_path.contains("beautify"))
        || (text.contains(";eval \"$Az$Bz$Cz$Dz") && text.contains("z='"))
        || (text.contains("eval(compile(") && text.contains("^ ord("))
    {
        return true;
    }

    static ASCII_UNICODE_ESC_RUN_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let esc_run_re = ASCII_UNICODE_ESC_RUN_RE.get_or_init(|| {
        Regex::new(r#"(?:\\?['"])(?:\\+(?:u00|x)[467][0-9a-fA-F]){6,}(?:\\?['"])"#).unwrap()
    });
    let head_window = &text[..text.floor_char_boundary(65_536.min(text.len()))];
    if !lower_path.contains("/test/")
        && !lower_path.contains("/tests/")
        && !lower_path.ends_with(".min.js")
        && esc_run_re.find_iter(head_window).take(4).count() >= 4
    {
        return true;
    }

    // Detect permutation-array string reconstruction obfuscators: `.build(["chunk0","chunk1",...],[0,2,1,...])`
    if text.contains(".build([") {
        static PERM_ARRAY_BUILD_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let perm_re = PERM_ARRAY_BUILD_RE.get_or_init(|| {
            Regex::new(
                r#"\b[a-zA-Z0-9_$]{1,8}\.build\(\s*\[(?:\s*"[^"\r\n]{1,40}"\s*,){1,}\s*"[^"\r\n]{1,40}"\s*\]\s*,\s*\[(?:\s*\d+\s*,){1,}\s*\d+\s*\]\s*\)"#,
            )
            .unwrap()
        });
        if perm_re.find_iter(text).take(5).count() >= 5 {
            return true;
        }
    }

    // Detect dynamic base64-decoded module specifiers inside `require(Buffer.from('...', 'base64'))`
    static B64_REQUIRE_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let b64_req_re = B64_REQUIRE_RE.get_or_init(|| {
        Regex::new(
            r#"require\s*\(\s*Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{4,64}['"]\s*,\s*['"]base64['"]\s*\)"#,
        )
        .unwrap()
    });
    if b64_req_re.is_match(head_window) {
        return true;
    }

    // Detect Python `exec`/`eval` wrapping `b64decode`/`codecs.decode` with token/character-map
    // substitution, `eval(compile(...))`, `marshal.loads`, or EBCDIC `cp1026` obfuscation. The
    // decode, the executor, and the substitution must sit in one ~600-byte window: a file that
    // happens to use `b64decode` in one helper and `eval` in another is ordinary code.
    if text.len() <= 262_144
        && (decode_exec_substitution_in_window(text)
            || ((text.contains("from marshal import loads") || text.contains("marshal.loads("))
                && text.contains("exec(loads("))
            || text.contains(".decode('cp1026')")
            || text.contains(".decode(\"cp1026\")"))
    {
        return true;
    }

    static ILLUSION_IDENT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let illusion_re = ILLUSION_IDENT_RE
        .get_or_init(|| Regex::new(r"\b(?:[DOo][DOo0]{15,}|[lI][lI1]{15,})\b").unwrap());
    for mat in illusion_re.find_iter(text) {
        let s = mat.as_str();
        let first = s.chars().next().unwrap_or(' ');
        // Require a mix of at least 2 distinct homoglyph characters (excluding repeated 'OOOO...' or 'IIII...')
        if s.chars().any(|c| c != first)
            && (s.contains('0')
                || (s.contains('O') && s.contains('o'))
                || (s.contains('D') && s.contains('O'))
                || (s.contains('l') && (s.contains('I') || s.contains('1'))))
        {
            return true;
        }
    }

    // Self-decoding VM strings (Illusion-style packers): a large literal fed to
    // `eval(`/`Function(` whose code introspects its own function via `<fn>.toString()`
    // to decode itself, and drives a computed numeric dispatch table (4+ digit octal
    // literals in arithmetic / switch-case). Raw entropy is LOW (plain ASCII), so the
    // entropy branch never fires; the conjunction of self-reference + octal dispatch is
    // the fingerprint. Legitimate debugging `fn.toString()` never co-occurs with dense
    // long-octal dispatch tables.
    static VM_FN_DEF_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static LONG_OCTAL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let long_octals = LONG_OCTAL_RE
        .get_or_init(|| Regex::new(r"\b0o[0-7]{4,}\b").unwrap())
        .find_iter(text)
        .count();
    if long_octals >= 5 && (text.contains("eval(") || text.contains("Function(")) {
        let fn_def_re = VM_FN_DEF_RE
            .get_or_init(|| Regex::new(r"function\s+([A-Za-z_$][A-Za-z0-9_$]{2,})\s*\(").unwrap());
        for caps in fn_def_re.captures_iter(text) {
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if !name.is_empty() && text.contains(&format!("{}.toString()", name)) {
                return true;
            }
        }
    }
    false
}

/// Detect horizontal whitespace viewport padding (e.g. 200+ spaces after a statement to hide a
/// single-line implant off-screen) and compute maximum per-line non-whitespace Shannon entropy.
pub(super) fn inspect_line_padding_and_non_ws_entropy(text: &str) -> (bool, f64, Option<String>) {
    let mut has_viewport_padding = false;
    let mut max_non_ws_entropy: f64 = 0.0;
    let mut preview: Option<String> = None;

    static VIEWPORT_PAD_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let pad_re = VIEWPORT_PAD_RE
        .get_or_init(|| Regex::new(r"\S[ \t]{150,}(?:global|window|var |let |const |function|\(|_|eval|require|exec|import)").unwrap());

    for line in text.lines() {
        if line.len() > 300 && pad_re.is_match(line) {
            has_viewport_padding = true;
            let collapsed = collapse_horizontal_whitespace(line);
            preview = Some(collapsed.chars().take(240).collect());
        }
        if line.len() > 1500 {
            let non_ws: Vec<u8> = line
                .bytes()
                .filter(|&b| b != b' ' && b != b'\t' && b != b'\r')
                .collect();
            if non_ws.len() > 1200 {
                let ent = shannon_entropy(&non_ws);
                if ent > max_non_ws_entropy {
                    max_non_ws_entropy = ent;
                }
            }
        }
    }

    (has_viewport_padding, max_non_ws_entropy, preview)
}

/// Whether any single long line both packs high-entropy content AND itself carries a
/// decode/execution marker. Packed payloads put the encoded blob and its decoder on the
/// same line; legitimate bundles with one long high-diversity line (embedded osascript /
/// PowerShell one-liners, minified data tables) carry their decode markers elsewhere in
/// the file, so line-scoped corroboration keeps the entropy branch off them.
pub(super) fn has_high_entropy_line_with_sink_marker(text: &str, entropy_cut: f64) -> bool {
    for line in text.lines() {
        if line.len() <= 1500 {
            continue;
        }
        let non_ws: Vec<u8> = line
            .bytes()
            .filter(|&b| b != b' ' && b != b'\t' && b != b'\r')
            .collect();
        if non_ws.len() <= 1200 || shannon_entropy(&non_ws) <= entropy_cut {
            continue;
        }
        if [
            "eval(",
            "Function(",
            "fromCharCode",
            "b64decode",
            "btoa(",
            "atob(",
            "createDecipheriv",
            "charCodeAt",
            "__import__",
            "exec(",
        ]
        .iter()
        .any(|m| line.contains(m))
        {
            return true;
        }
    }
    false
}
