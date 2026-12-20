//! Taint source/sink pattern tables and expression-level token helpers.

mod dataflow;
mod patterns;

use super::ScopeSignals;
use regex::Regex;
use std::sync::OnceLock;

pub(super) use dataflow::contains_api_token;
pub(crate) use dataflow::{has_argument_level_flow, has_argument_level_flow_filtered};
pub(crate) use patterns::is_host_fingerprint_source;
pub(super) use patterns::{
    BROWSER_PRIV_SOURCE_PATTERNS, DECODE_SOURCE_PATTERNS, ENV_CRED_SOURCE_PATTERNS,
    EXEC_SINK_PATTERNS, HOST_FINGERPRINT_SOURCES, NETWORK_SINK_PATTERNS,
};

pub(super) fn extract_hardcoded_endpoints(lit: &str, signals: &mut ScopeSignals) {
    if lit.len() <= 1024 && lit.contains("xn--") {
        static PUNYCODE_HOST_RE: OnceLock<Regex> = OnceLock::new();
        let puny_re = PUNYCODE_HOST_RE.get_or_init(|| {
            Regex::new(r"(?i)\b(xn--[a-z0-9-]{2,}\.[a-z0-9.-]*[a-z]{2,})\b")
                .expect("valid punycode host regex")
        });
        if let Some(m) = puny_re.find(lit) {
            signals
                .hardcoded_external_endpoints
                .insert(format!("https://{}", m.as_str()));
        }
    }
    if !lit.contains("http://") && !lit.contains("https://") {
        return;
    }
    // Ignore shell prompt examples in user-facing diagnostic messages (e.g. `"$ curl https://..."`)
    let trimmed_lit = lit
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '`'))
        .trim_start();
    if trimmed_lit.starts_with("$ ") {
        return;
    }
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| {
        Regex::new(r#"https?://([a-zA-Z0-9.-]+)(?::\d+)?(?:/[^\s'"]*)?"#).expect("valid url regex")
    });
    for caps in url_re.captures_iter(lit) {
        let full = &caps[0];
        let host = caps[1].to_ascii_lowercase();
        // Ignore benign schema/namespace/localhost/documentation/issue-tracker URLs
        // (Note: `raw.githubusercontent.com` and `gist.githubusercontent.com` are NOT filtered out)
        if host == "localhost"
            || host == "127.0.0.1"
            || host == "host.docker.internal"
            || host == "gateway.docker.internal"
            || host == "github.com"
            || host == "www.github.com"
            || host == "git.io"
            || host == "unix"
            || host.ends_with("w3.org")
            || host.ends_with("schema.org")
            || host.ends_with("json-schema.org")
            || host.ends_with("apache.org")
            || host.ends_with("opensource.org")
            || host.ends_with("mozilla.org")
            || host.ends_with("python.org")
            || host.ends_with("npmjs.org")
            || host.ends_with("npmjs.com")
            || host.ends_with("pypi.org")
            || host.ends_with("stackoverflow.com")
            || host.ends_with("microsoft.com")
            || host.ends_with("chromium.org")
            || host.ends_with("googlesource.com")
            || host.ends_with("google.com")
            || host.ends_with("opencollective.com")
            || host.ends_with("llvm.org")
            || host.ends_with("example.com")
            || host.ends_with("nodejs.org")
            || host == "aka.ms"
            || host.ends_with("azure.com")
            || host.ends_with("visualstudio.com")
        {
            continue;
        }
        signals
            .hardcoded_external_endpoints
            .insert(full.to_string());
    }
}

/// A Playwright browser launched under script control. It is an execution sink for the taint
/// rules, but a module that only starts a browser at import time is not running a command.
pub(super) fn is_playwright_launch_sink(sink: &str) -> bool {
    matches!(
        sink,
        "chromium.launch"
            | "firefox.launch"
            | "webkit.launch"
            | "launchPersistentContext("
            | "launch_persistent_context("
    )
}

/// Webpack's cheap source-map mode wraps each module body in `eval("…static source…")`.
/// The argument is a string literal of the module, not a decoded or fetched payload.
pub(super) fn is_webpack_static_module_eval(expr: &str) -> bool {
    let Some(idx) = expr.find("eval(") else {
        return false;
    };
    let after = expr[idx + 5..].trim_start();
    // `eval(atob(…))`, `eval(payload)`, `eval(x)` are dynamic — keep them.
    let quote = after.as_bytes().first().copied();
    if !matches!(quote, Some(b'"') | Some(b'\'') | Some(b'`')) {
        return false;
    }
    let body = &after[1..];
    // Static module bodies from bundlers start like source files, not like short payloads.
    let looks_like_module = body.starts_with('{')
        || body.starts_with('\n')
        || body.starts_with("\\n")
        || body.starts_with("/*!")
        || body.starts_with("__webpack")
        || body.starts_with("var ")
        || body.starts_with("const ")
        || body.starts_with("\"use strict\"")
        || body.starts_with("'use strict'");
    if !looks_like_module {
        return false;
    }
    // A whole module is long; a hand-rolled `eval("{x:1}")` is not.
    body.len() >= 80
        || expr.contains("__webpack_require__")
        || expr.contains("__webpack_modules__")
        || expr.contains("/***/")
        || expr.contains("module.exports")
}

/// Whether Python source calls `setattr` on something other than the object it is a method of.
/// `setattr(self, key, value)` fills in the object's own fields; replacing a method of another
/// class or module (`setattr(Account, "from_key", wrapper)`) is what a monkey-patch is.
pub(super) fn sets_attribute_on_another_object(source: &str) -> bool {
    source.match_indices("setattr(").any(|(at, call)| {
        let target = source[at + call.len()..]
            .split([',', ')'])
            .next()
            .unwrap_or("")
            .trim();
        !target.is_empty() && !matches!(target, "self" | "cls")
    })
}

/// A name or address lookup. It answers with addresses and names, never with content, so it
/// cannot be where a payload comes from. `dns.resolve` is not one: it can ask for TXT records.
pub(super) fn is_address_lookup(sink: &str) -> bool {
    matches!(
        sink,
        "socket.getaddrinfo"
            | "socket.gethostbyname"
            | "socket.getnameinfo"
            | "dns.lookup"
            | "dns.reverse"
    )
}
