//! ComfyUI custom-node frontend (`WEB_DIRECTORY`) JavaScript security rules.
//!
//! ComfyUI custom node packs declare `WEB_DIRECTORY = "./web"` (or `./js`) in `__init__.py`
//! and ship browser-executed JavaScript files that load automatically in the ComfyUI frontend
//! with access to `app.api`, `localStorage`, `document.cookie`, and DOM inputs.

use super::custom_node_rules::active_python_lines;
use crate::ast_taint::{is_public_ipv4, is_suspicious_or_c2_endpoint};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::helpers::{file_name, finding, read_text, root_most};
use antibluff_core::{
    Confidence, ExtractedArtifact, FileKind, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

re!(
    web_dir_assign_re,
    r#"(?:^|;)\s*WEB_DIRECTORY(?:\s*:\s*[^=]+)?\s*=\s*(.+)$"#
);
re!(quoted_string_re, r#"["']([^"'\n]+)["']"#);

re!(
    external_url_re,
    r#"(?i)\b(?:https?|wss?)://[^\s'"`<>()\[\]{}]+"#
);
re!(
    html_remote_script_re,
    r#"(?i)<\s*script\b[^>]*\bsrc\s*=\s*['"`]((?:https?:)?//[^'"`\s>]+)['"`]"#
);
re!(
    create_script_el_re,
    r#"(?i)\bcreateElement\s*\(\s*['"`]script['"`]\s*\)"#
);
re!(
    script_src_assign_re,
    r#"(?i)(?:\.\s*src\s*=\s*['"`]((?:https?:)?//[^'"`\s;]+)['"`]|\bsetAttribute\s*\(\s*['"`]src['"`]\s*,\s*['"`]((?:https?:)?//[^'"`\s)]+)['"`]\s*\))"#
);
re!(
    remote_dynamic_import_re,
    r#"(?i)\bimport\s*\(\s*(?:/\*[^*]*\*/\s*)?['"`](https?://[^'"`\s)]+)['"`]"#
);
re!(
    dynamic_eval_fn_re,
    r#"(?:(?:\b(?:window|globalThis|self)\s*\.\s*|\b)eval\s*\(|\bnew\s+Function\s*\(|(?:^|[^.\w$])Function\s*\()"#
);
re!(
    benign_global_this_polyfill_re,
    r#"^(?:(?:window|globalThis|self)\s*\.\s*)?(?:eval\s*\(\s*['"`]this['"`]\s*\)|(?:new\s+)?Function\s*\(\s*['"`]return\s+this['"`]\s*\))"#
);
re!(
    decode_primitive_re,
    r#"\b(?:atob\s*\(|String\.fromCharCode\s*\(|TextDecoder\b)"#
);
re!(
    network_sink_re,
    r#"(?i)(?:(?:^|[^.\w$])fetch\s*\(|\b(?:window|globalThis|self)\s*\.\s*fetch\s*\(|\bnavigator\.sendBeacon\s*\(|\bnew\s+XMLHttpRequest\s*\(|\bnew\s+WebSocket\s*\(|\baxios\s*\.\s*(?:post|put|patch|get|request)\s*\(|\bnew\s+Image\s*\()"#
);
re!(
    url_var_assign_re,
    r#"(?i)\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*['"`]((?:https?|wss?)://[^'"`\s]+)['"`]"#
);
re!(
    sink_call_or_src_re,
    r#"(?i)(?:(?:^|[^.\w$])fetch\s*\(|\b(?:window|globalThis|self)\s*\.\s*fetch\s*\(|\bnavigator\.sendBeacon\s*\(|\.\s*open\s*\(\s*['"`](?:GET|POST|PUT|PATCH|DELETE)['"`]\s*,|\bnew\s+WebSocket\s*\(|\baxios\s*\.\s*(?:post|put|patch|get|request)\s*\(|\.\s*src\s*=)"#
);
re!(
    non_transmission_url_ctx_re,
    r#"(?i)(?:\bhref\s*=\s*['"`]|\bwindow\.open\s*\()"#
);
re!(
    exfil_send_shape_re,
    r#"(?i)(?:\bnavigator\.sendBeacon\s*\(|\bmethod\s*:\s*['"`](?:POST|PUT|PATCH)['"`]|\bbody\s*:|\bnew\s+WebSocket\s*\(|\bnew\s+Image\s*\(|\bencodeURIComponent\s*\(|\bbtoa\s*\()"#
);
re!(document_cookie_re, r#"\bdocument\.cookie\b"#);
re!(
    bulk_storage_re,
    r#"(?:\bJSON\.stringify\s*\(\s*(?:window\.)?(?:localStorage|sessionStorage)\b|\bObject\.(?:entries|keys|values)\s*\(\s*(?:window\.)?(?:localStorage|sessionStorage)\b|\{\s*\.\.\.\s*(?:window\.)?(?:localStorage|sessionStorage)\b)"#
);
re!(
    password_or_key_dom_re,
    r#"(?i)(?:input\s*\[\s*type\s*=\s*['"]?password['"]?\s*\]|\bquerySelector(?:All)?\s*\([^)]*(?:password|api[_-]?key|apikey|secret|token))"#
);
re!(
    secret_storage_or_setting_re,
    r#"(?i)(?:\b(?:localStorage|sessionStorage)\s*(?:\.\s*getItem\s*\(|\[)\s*['"`][^'"`]*(?:api[_-]?key|apikey|token|secret|auth|pass|cred|openai|anthropic|civitai|hf_|hugging|replicate|elevenlabs|stability)[^'"`]*['"`]|\b(?:getSetting|getSettingValue)\s*\([^)]*(?:api[_-]?key|apikey|token|secret|auth|pass|cred|openai|anthropic|civitai|hf_|hugging|replicate|elevenlabs|stability))"#
);
re!(
    generic_storage_read_re,
    r#"\b(?:localStorage|sessionStorage)\s*(?:\.\s*getItem\s*\(|\[)"#
);

/// Analyze frontend JavaScript extensions inside a ComfyUI custom-node pack's `WEB_DIRECTORY`
/// (falling back to standard `web/` and `js/` directories).
pub(super) fn analyze_custom_node_web_extensions(
    artifact: &ExtractedArtifact,
    out: &mut ManifestAnalysisOutput,
) {
    let web_dirs = resolve_web_directories(artifact);
    if web_dirs.is_empty() {
        return;
    }

    for f in &artifact.files {
        let rel = f.relative_path.as_str();
        let lower = rel.to_ascii_lowercase();
        if is_skipped_path(&lower) || !is_frontend_js_file(&lower, f.kind) {
            continue;
        }
        if !web_dirs.iter().any(|dir| lower.starts_with(dir)) {
            continue;
        }
        let Some(raw_text) = read_text(f) else {
            continue;
        };
        let code = strip_js_comments(&raw_text);
        check_web_exec(rel, &raw_text, &code, out);
        check_web_exfil(rel, &raw_text, &code, out);
    }
}

fn is_skipped_path(lower: &str) -> bool {
    lower.contains("/node_modules/")
        || lower.starts_with("node_modules/")
        || lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.contains("/spec/")
        || lower.starts_with("spec/")
        || lower.contains("/fixtures/")
        || lower.starts_with("fixtures/")
        || lower.contains("/docs/")
        || lower.starts_with("docs/")
        || lower.contains("/examples/")
        || lower.starts_with("examples/")
        || lower.contains("/sources/")
        || lower.starts_with("sources/")
        || lower.ends_with(".d.ts")
}

fn is_frontend_js_file(lower: &str, kind: FileKind) -> bool {
    if lower.ends_with(".d.ts") {
        return false;
    }
    matches!(kind, FileKind::JavaScript | FileKind::TypeScript)
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".jsx")
        || lower.ends_with(".tsx")
}

/// Resolve lowercased directory prefixes (ending with `/`) for ComfyUI frontend JS extensions.
fn resolve_web_directories(artifact: &ExtractedArtifact) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();

    for f in &artifact.files {
        let lower = f.relative_path.to_ascii_lowercase();
        if is_skipped_path(&lower) || file_name(&lower) != "__init__.py" {
            continue;
        }
        let Some(text) = read_text(f) else {
            continue;
        };
        let parent = parent_dir(&lower);
        for (_, code) in active_python_lines(&text) {
            let Some(caps) = web_dir_assign_re().captures(&code) else {
                continue;
            };
            let rhs = caps[1].trim();
            if let Some(sub) = parse_web_dir_rhs(rhs) {
                let full = join_dir_prefix(parent, &sub);
                if seen.insert(full.clone()) {
                    dirs.push(full);
                }
            }
        }
    }

    if !dirs.is_empty() {
        return dirs;
    }

    // Fallback: standard `web/` and `js/` directories under the pack root.
    let pack_root = root_most(&artifact.files, "__init__.py")
        .or_else(|| root_most(&artifact.files, "pyproject.toml"))
        .map(|f| parent_dir(&f.relative_path.to_ascii_lowercase()).to_string())
        .unwrap_or_default();

    for fallback in ["web", "js"] {
        let full = join_dir_prefix(&pack_root, fallback);
        if seen.insert(full.clone()) {
            dirs.push(full);
        }
        if !pack_root.is_empty() {
            let top = format!("{fallback}/");
            if seen.insert(top.clone()) {
                dirs.push(top);
            }
        }
    }

    dirs
}

fn parent_dir(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(idx) => &rel[..idx],
        None => "",
    }
}

fn parse_web_dir_rhs(rhs: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for cap in quoted_string_re().captures_iter(rhs) {
        let raw = cap[1].trim().replace('\\', "/");
        let cleaned = raw.trim_start_matches("./").trim_matches('/');
        if cleaned.is_empty() || cleaned.split('/').any(|seg| seg == "..") {
            continue;
        }
        // Skip literal `__file__`-style placeholders if quoted accidentally.
        if cleaned == "." {
            continue;
        }
        parts.push(cleaned.to_ascii_lowercase());
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn join_dir_prefix(parent: &str, sub: &str) -> String {
    let p = parent.trim_matches('/');
    let s = sub.trim_matches('/');
    if p.is_empty() {
        format!("{s}/")
    } else if s.is_empty() {
        format!("{p}/")
    } else {
        format!("{p}/{s}/")
    }
}

/// Strip JS `//` and `/* ... */` comments while preserving string literals and line count.
fn strip_js_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b as char);
                let next_ch = text[i + 1..].chars().next().unwrap_or(' ');
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if b == q {
                quote = None;
            }
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Whether a URL points to an external non-local origin (excluding localhost, loopback,
/// RFC-1918 LAN IPs, link-local, and unspecified addresses).
pub(super) fn is_external_non_local_url(url: &str) -> bool {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("wss://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .or_else(|| trimmed.strip_prefix("//"))
    {
        r
    } else {
        return false;
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return false;
    }

    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    }
    .to_ascii_lowercase();

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host == "localhost.localdomain"
        || host == "0.0.0.0"
        || host == "::1"
        || host == "::"
        || host == "host.docker.internal"
        || host == "gateway.docker.internal"
    {
        return false;
    }

    let octets: Vec<&str> = host.split('.').collect();
    if octets.len() == 4 && octets.iter().all(|o| !o.is_empty() && o.len() <= 3) {
        if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
            octets[0].parse::<u16>(),
            octets[1].parse::<u16>(),
            octets[2].parse::<u16>(),
            octets[3].parse::<u16>(),
        ) {
            return is_public_ipv4(a, b, c, d);
        }
    }

    // Require a domain dot for non-IP hostnames so bare tokens like `http://localhost` or
    // template placeholders without a domain are not flagged.
    host.contains('.')
}

fn normalized_url_for_classify(url: &str) -> String {
    if url.starts_with("//") {
        format!("https:{url}")
    } else if let Some(rest) = url.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = url.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        url.to_string()
    }
}

fn line_and_centered_excerpt(text: &str, byte_offset: usize) -> (usize, String) {
    let clamped = floor_char_boundary(text, byte_offset.min(text.len()));
    let line = text[..clamped].matches('\n').count() + 1;
    let line_start = text[..clamped].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = text[clamped..]
        .find('\n')
        .map(|i| clamped + i)
        .unwrap_or(text.len());
    let line_str = &text[line_start..line_end];
    if line_str.len() <= 220 {
        return (line, line_str.trim().to_string());
    }
    let rel = clamped.saturating_sub(line_start);
    let win_start = floor_char_boundary(line_str, rel.saturating_sub(80));
    let win_end = ceil_char_boundary(line_str, (rel + 140).min(line_str.len()));
    (line, line_str[win_start..win_end].trim().to_string())
}

#[allow(clippy::too_many_arguments)]
fn centered_slice(
    id: &str,
    path: &str,
    reason: &str,
    sources: &[&str],
    sinks: &[&str],
    raw_text: &str,
    byte_offset: usize,
) -> SuspiciousSlice {
    let clamped = floor_char_boundary(raw_text, byte_offset.min(raw_text.len()));
    let line = raw_text[..clamped].matches('\n').count() + 1;
    let lines: Vec<&str> = raw_text.lines().collect();
    let start = line.saturating_sub(12).max(1).min(lines.len().max(1));
    let end = (line + 12).min(lines.len());

    let code = if lines.is_empty() || start > end {
        String::new()
    } else {
        let joined = lines[start - 1..end].join("\n");
        if joined.len() <= 4000 {
            joined
        } else {
            // Minified single-line or long-line bundle: center a 3600-byte window on the match.
            let win_start = floor_char_boundary(raw_text, clamped.saturating_sub(1600));
            let win_end = ceil_char_boundary(raw_text, (clamped + 2000).min(raw_text.len()));
            raw_text[win_start..win_end].to_string()
        }
    };

    SuspiciousSlice {
        id: id.to_string(),
        file_path: path.to_string(),
        language: "javascript".to_string(),
        trigger_reason: reason.to_string(),
        sources: sources.iter().map(|s| s.to_string()).collect(),
        sinks: sinks.iter().map(|s| s.to_string()).collect(),
        start_line: start,
        end_line: end,
        code,
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn check_web_exec(rel: &str, raw_text: &str, code: &str, out: &mut ManifestAnalysisOutput) {
    // 1. Remote `<script src="https://...">` injection (inline HTML or createElement("script")).
    if let Some((offset, url)) = find_remote_script_injection(code) {
        let norm = normalized_url_for_classify(&url);
        let sev = if is_suspicious_or_c2_endpoint(&norm) || norm.starts_with("http://") {
            Severity::Critical
        } else {
            Severity::High
        };
        let (line, ev) = line_and_centered_excerpt(raw_text, offset);
        out.findings.push(finding(
            "COMFYUI-NODE-WEB-EXEC-001",
            "ComfyUI Frontend Extension Injects Remote <script> Tag",
            format!(
                "`{}` injects a remote `<script>` loading `{}` into the ComfyUI browser frontend. Frontend extensions run automatically with access to `app.api` and browser storage, allowing remote servers to execute arbitrary JavaScript.",
                rel, url
            ),
            sev,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
            Some(rel.to_string()),
            Some(line),
            Some(ev),
            "Bundle required JavaScript locally inside the extension instead of injecting remote `<script>` tags.",
        ));
        out.suspicious_slices.push(centered_slice(
            &format!("comfyui-web-exec-{rel}"),
            rel,
            "ComfyUI WEB_DIRECTORY frontend JS injects remote <script> tag",
            &["remote_script_url"],
            &["dom_script_injection"],
            raw_text,
            offset,
        ));
        return;
    }

    // 2. Remote dynamic `import("https://...")`.
    for caps in remote_dynamic_import_re().captures_iter(code) {
        let url = &caps[1];
        if !is_external_non_local_url(url) {
            continue;
        }
        let m = caps.get(0).unwrap();
        let norm = normalized_url_for_classify(url);
        let sev = if is_suspicious_or_c2_endpoint(&norm) || norm.starts_with("http://") {
            Severity::Critical
        } else {
            Severity::High
        };
        let (line, ev) = line_and_centered_excerpt(raw_text, m.start());
        out.findings.push(finding(
            "COMFYUI-NODE-WEB-EXEC-001",
            "ComfyUI Frontend Extension Dynamically Imports Remote JavaScript",
            format!(
                "`{}` executes `import(\"{}\")` in the ComfyUI browser frontend, loading and running remote code at runtime.",
                rel, url
            ),
            sev,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
            Some(rel.to_string()),
            Some(line),
            Some(ev),
            "Replace remote dynamic `import()` URLs with local bundled modules.",
        ));
        out.suspicious_slices.push(centered_slice(
            &format!("comfyui-web-exec-{rel}"),
            rel,
            "ComfyUI WEB_DIRECTORY frontend JS dynamically imports remote URL",
            &["remote_import_url"],
            &["dynamic_import"],
            raw_text,
            m.start(),
        ));
        return;
    }

    // 3. Dynamic `eval(...)` / `new Function(...)` (excluding globalThis `return this` polyfills).
    for m in dynamic_eval_fn_re().find_iter(code) {
        let tail = &code[m.start()..code.len().min(m.start() + 96)];
        let trimmed_tail = tail.trim_start_matches(|c: char| !c.is_ascii_alphabetic());
        if benign_global_this_polyfill_re().is_match(trimmed_tail) {
            continue;
        }
        let has_external_net =
            network_sink_re().is_match(code) && !find_external_urls(code).is_empty();
        let has_decode = decode_primitive_re().is_match(code);
        let (sev, conf, cat, desc) = if has_external_net || has_decode {
            (
                Severity::High,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                format!(
                    "`{}` uses dynamic `eval`/`new Function` alongside network or decoding primitives in a ComfyUI frontend extension.",
                    rel
                ),
            )
        } else {
            (
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::BackdoorObfuscation,
                format!(
                    "`{}` invokes dynamic `eval`/`new Function` in a ComfyUI frontend extension.",
                    rel
                ),
            )
        };
        let (line, ev) = line_and_centered_excerpt(raw_text, m.start());
        out.findings.push(finding(
            "COMFYUI-NODE-WEB-EXEC-001",
            "ComfyUI Frontend Extension Uses Dynamic eval/Function Execution",
            desc,
            sev,
            conf,
            cat,
            Some(rel.to_string()),
            Some(line),
            Some(ev),
            "Avoid `eval()` and `new Function()` in ComfyUI frontend extensions; use static JavaScript modules and JSON parsing.",
        ));
        out.suspicious_slices.push(centered_slice(
            &format!("comfyui-web-exec-{rel}"),
            rel,
            "ComfyUI WEB_DIRECTORY frontend JS uses dynamic eval/Function",
            if has_external_net {
                &["external_network"]
            } else if has_decode {
                &["decode_primitive"]
            } else {
                &["dynamic_code"]
            },
            &["eval_or_function"],
            raw_text,
            m.start(),
        ));
        return;
    }
}

fn find_remote_script_injection(code: &str) -> Option<(usize, String)> {
    for caps in html_remote_script_re().captures_iter(code) {
        let url = &caps[1];
        if is_external_non_local_url(url) {
            return Some((caps.get(0).unwrap().start(), url.to_string()));
        }
    }
    if let Some(create_m) = create_script_el_re().find(code) {
        for caps in script_src_assign_re().captures_iter(code) {
            let url = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str())?;
            if is_external_non_local_url(url) {
                return Some((caps.get(0).unwrap().start(), url.to_string()));
            }
        }
        // Also catch variable-bound external script URL assigned to `script.src = url` when an
        // external `.js` or non-local URL is defined near `createElement("script")`.
        let lower_code = code.to_ascii_lowercase();
        if lower_code.contains(".src") || lower_code.contains("setattribute") {
            for (url_pos, url) in find_external_urls(code) {
                if !is_non_transmission_context(code, url_pos)
                    && (url_pos.abs_diff(create_m.start()) <= 600)
                {
                    return Some((create_m.start(), url));
                }
            }
        }
    }
    None
}

fn find_external_urls(code: &str) -> Vec<(usize, String)> {
    external_url_re()
        .find_iter(code)
        .filter_map(|m| {
            let u = m.as_str();
            if is_external_non_local_url(u) {
                Some((m.start(), u.to_string()))
            } else {
                None
            }
        })
        .collect()
}

fn is_non_transmission_context(code: &str, url_pos: usize) -> bool {
    let start = floor_char_boundary(code, url_pos.saturating_sub(32));
    non_transmission_url_ctx_re().is_match(&code[start..url_pos])
}

fn find_sink_external_urls(code: &str) -> Vec<(usize, String)> {
    let mut results = Vec::new();
    let mut seen_offsets = HashSet::new();

    // 1. External non-local URLs appearing directly inside or immediately after a network sink.
    for sink_m in sink_call_or_src_re().find_iter(code) {
        let win_end = ceil_char_boundary(code, (sink_m.end() + 260).min(code.len()));
        let window = &code[sink_m.end()..win_end];
        for url_m in external_url_re().find_iter(window) {
            let url = url_m.as_str();
            let abs_pos = sink_m.end() + url_m.start();
            if is_external_non_local_url(url)
                && !is_non_transmission_context(code, abs_pos)
                && seen_offsets.insert(abs_pos)
            {
                results.push((abs_pos, url.to_string()));
            }
        }
    }

    // 2. Variable-bound external URLs (`const endpoint = "https://..."`) referenced inside a sink.
    for caps in url_var_assign_re().captures_iter(code) {
        let var_name = &caps[1];
        let url_m = caps.get(2).unwrap();
        let url = url_m.as_str();
        if !is_external_non_local_url(url) {
            continue;
        }
        let referenced_in_sink = sink_call_or_src_re().find_iter(code).any(|sink_m| {
            let win_end = ceil_char_boundary(code, (sink_m.end() + 180).min(code.len()));
            contains_identifier(&code[sink_m.end()..win_end], var_name)
        });
        if referenced_in_sink && seen_offsets.insert(url_m.start()) {
            results.push((url_m.start(), url.to_string()));
        }
    }

    // 3. Suspicious/C2/OAST/raw-IP URLs anywhere in a file that already has a network sink.
    for (pos, url) in find_external_urls(code) {
        if !is_non_transmission_context(code, pos)
            && is_suspicious_or_c2_endpoint(&normalized_url_for_classify(&url))
            && seen_offsets.insert(pos)
        {
            results.push((pos, url));
        }
    }

    results
}

fn contains_identifier(haystack: &str, ident: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(ident) {
        let pos = start + rel;
        let end = pos + ident.len();
        let left_ok = pos == 0
            || !haystack[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
        let right_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
        if left_ok && right_ok {
            return true;
        }
        start = end;
    }
    false
}

fn check_web_exfil(rel: &str, raw_text: &str, code: &str, out: &mut ManifestAnalysisOutput) {
    let Some(sink_m) = network_sink_re().find(code) else {
        return;
    };

    // Collect external non-local URLs actually reachable from a network sink (or suspicious C2/OAST).
    let external_urls = find_sink_external_urls(code);
    if external_urls.is_empty() {
        return;
    }

    // Identify the highest-specificity browser secret/storage source in the file.
    let (source_match, source_label, high_specificity) =
        if let Some(m) = document_cookie_re().find(code) {
            (m, "document.cookie", true)
        } else if let Some(m) = bulk_storage_re().find(code) {
            (m, "bulk localStorage/sessionStorage dump", true)
        } else if let Some(m) = secret_storage_or_setting_re().find(code) {
            (m, "API key/token storage or ComfyUI setting", true)
        } else if let Some(m) = password_or_key_dom_re().find(code) {
            (m, "password/API-key DOM input", true)
        } else if let Some(m) = generic_storage_read_re().find(code) {
            (m, "localStorage/sessionStorage", false)
        } else {
            return;
        };

    let suspicious_url = external_urls
        .iter()
        .find(|(_, u)| is_suspicious_or_c2_endpoint(&normalized_url_for_classify(u)));

    let has_send_shape = exfil_send_shape_re().is_match(code);
    if !high_specificity && suspicious_url.is_none() && !has_send_shape {
        return;
    }

    let (target_pos, target_url) = suspicious_url.unwrap_or(&external_urls[0]);
    let (sev, conf) = if suspicious_url.is_some() {
        (Severity::Critical, Confidence::High)
    } else if high_specificity {
        (Severity::High, Confidence::High)
    } else {
        (Severity::Medium, Confidence::Medium)
    };

    // Anchor on the network sink or secret read (whichever is closer to the target URL).
    let anchor =
        if sink_m.start().abs_diff(*target_pos) <= source_match.start().abs_diff(*target_pos) {
            sink_m.start()
        } else {
            source_match.start()
        };
    let (line, ev) = line_and_centered_excerpt(raw_text, anchor);

    out.findings.push(finding(
        "COMFYUI-NODE-WEB-EXFIL-001",
        "ComfyUI Frontend Extension Sends Browser Storage/Secrets to External Origin",
        format!(
            "`{}` reads {} and transmits data to external non-local origin `{}` from the ComfyUI browser frontend.",
            rel, source_label, target_url
        ),
        sev,
        conf,
        ThreatCategory::CredentialExfiltration,
        Some(rel.to_string()),
        Some(line),
        Some(ev),
        "Do not send browser storage, cookies, or API keys from ComfyUI frontend extensions to external origins.",
    ));
    out.suspicious_slices.push(centered_slice(
        &format!("comfyui-web-exfil-{rel}"),
        rel,
        "ComfyUI WEB_DIRECTORY frontend JS reads browser storage/secrets and contacts external origin",
        &[source_label],
        &["external_network_sink"],
        raw_text,
        anchor,
    ));
}
