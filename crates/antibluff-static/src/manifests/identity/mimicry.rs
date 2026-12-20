//! Typosquat / primitive mimicry, Node built-ins, CSP checks, and companion delegation.

use super::damerau_levenshtein;
use antibluff_core::ExtractedArtifact;
use serde_json::Value;
use std::collections::BTreeSet;

/// Check whether a dependency or package name contains a 1-edit-distance typosquat of a canonical
/// security/network/crypto primitive (`https` -> `htps`, `cipheriv` -> `ipheriv`, `crypto` -> `cryto`, `requests` -> `reqeusts`).
pub(crate) fn detect_typosquat_or_primitive_mimicry(dep_name: &str) -> Option<String> {
    const CANONICAL_PRIMITIVES: &[&str] = &[
        "https",
        "cipheriv",
        "decipheriv",
        "crypto",
        "cryptography",
        "openssl",
        "requests",
        "urllib3",
        "fetch",
        "axios",
        "ethers",
        "puppeteer",
        "playwright",
        "termcolor",
        "colorama",
        "flask",
        "django",
        "pygame",
        "discord",
        "twine",
        "lightgbm",
        "pytorch",
        "tensorflow",
    ];
    // Exclude valid distinct words that happen to be 1 edit from a primitive (`http`/`httpx` vs
    // `https`), plus legitimate single-token libraries that sit 1 edit from a short primitive
    // (`ofetch` vs `fetch`, a stand-alone `axis` vs `axios`).
    const VALID_DISTINCT_TOKENS: &[&str] = &[
        "http", "https", "httpx", "http2", "cipher", "decipher", "crypt", "crypto", "request",
        "requests", "urllib", "urllib2", "ether", "ethers", "gaxios", "color", "colors", "ofetch",
        "axis", "fetch",
    ];

    let lower = dep_name.to_ascii_lowercase();
    // Evaluate only the package's *own* name (strip any `@scope/`). Critically, compare the whole
    // name as a single unit rather than splitting it into alphanumeric sub-tokens: a real typosquat
    // is a near-miss of the entire name (`axioss`, `reqeusts`, `djnago`), whereas descriptive
    // compound names legitimately contain sub-words that sit 1 edit from a primitive
    // (`@types/d3-axis` -> "axis"~"axios", `postcss-discard-comments` -> "discard"~"discord",
    // `micro-ftch` -> "ftch"~"fetch").
    let candidate = lower.rsplit('/').next().unwrap_or(&lower).trim();
    // Multi-word compound names (containing a separator) are descriptive, not typosquats.
    if candidate.contains(['-', '_', '.'])
        || candidate.len() < 4
        || VALID_DISTINCT_TOKENS.contains(&candidate)
    {
        return None;
    }
    for &prim in CANONICAL_PRIMITIVES {
        if candidate != prim
            && candidate.len().abs_diff(prim.len()) <= 1
            && damerau_levenshtein(candidate, prim) == 1
        {
            return Some(prim.to_string());
        }
    }
    None
}

pub(crate) fn is_node_builtin_module(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "async_hooks"
            | "buffer"
            | "child_process"
            | "cluster"
            | "console"
            | "constants"
            | "crypto"
            | "dgram"
            | "diagnostics_channel"
            | "dns"
            | "domain"
            | "events"
            | "fs"
            | "http"
            | "http2"
            | "https"
            | "inspector"
            | "module"
            | "net"
            | "os"
            | "path"
            | "perf_hooks"
            | "process"
            | "punycode"
            | "querystring"
            | "readline"
            | "repl"
            | "stream"
            | "string_decoder"
            | "sys"
            | "timers"
            | "tls"
            | "trace_events"
            | "tty"
            | "url"
            | "util"
            | "v8"
            | "vm"
            | "wasi"
            | "worker_threads"
            | "zlib"
    )
}

/// Whether an extension CSP (raw JSON text or policy string) permits dynamic code evaluation or
/// loading scripts from a remote origin.
///
/// `'wasm-unsafe-eval'` is the MV3-sanctioned way to run WebAssembly and is *not*
/// `'unsafe-eval'`; a naive substring match treated every wasm-using extension as weakened.
/// Remote origins only matter in code-loading directives (`script-src`, `default-src`,
/// `object-src`, `worker-src`); `frame-ancestors https://x.com` or `connect-src` do not load code.
///
/// MV3 splits the policy into `extension_pages` (privileged) and `sandbox` (pages Chrome
/// already isolates from every extension API; `'unsafe-eval'` is the documented reason the
/// key exists). Only `extension_pages` is privileged, so only it is checked.
pub(crate) fn csp_is_weakened(csp_text: &str) -> bool {
    let privileged: String = match serde_json::from_str::<Value>(csp_text) {
        Ok(Value::Object(map)) => map
            .get("extension_pages")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        Ok(Value::String(s)) => s,
        _ => csp_text.to_string(),
    };
    let lower = privileged.to_ascii_lowercase();
    let unsafe_eval = lower
        .match_indices("unsafe-eval")
        .any(|(idx, _)| !lower[..idx].ends_with("wasm-"));
    if unsafe_eval {
        return true;
    }
    lower
        .split([';', '"'])
        .map(str::trim)
        .filter(|d| {
            d.starts_with("script-src")
                || d.starts_with("default-src")
                || d.starts_with("object-src")
                || d.starts_with("worker-src")
        })
        .any(|d| d.contains("http://") || d.contains("https://"))
}

/// Registry history that makes a package "established": a companion-delegation shape in a
/// package with years of releases is an ecosystem convention (`remark-x` wrapping
/// `mdast-util-x`), not a throwaway shell published alongside its payload.
pub(crate) fn package_has_established_history(artifact: &ExtractedArtifact) -> bool {
    let meta = &artifact.metadata;
    let versions = meta
        .get("version_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let first = meta
        .get("first_published_at")
        .and_then(Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&chrono::Utc));
    match first {
        Some(first) => {
            let age = chrono::Utc::now().signed_duration_since(first);
            (versions >= 5 && age >= chrono::Duration::days(90))
                || (meta.get("registry_verified_live").and_then(Value::as_bool) == Some(true)
                    && age >= chrono::Duration::days(730))
        }
        None => false,
    }
}

/// Detect when a package delegates its execution to a single custom companion dependency sharing
/// a custom multi-token naming stem (e.g. `svelte-dim-ui` -> `hydration-dim-ui` or `new-ecro-1` -> `new-solt-1`) rather than an official framework.
pub(crate) fn detect_companion_delegation(
    pkg_name: &str,
    dep_name: &str,
    imported_pkgs: &BTreeSet<String>,
) -> bool {
    if pkg_name.is_empty() || dep_name.starts_with('@') || imported_pkgs.len() != 1 {
        return false;
    }
    if !imported_pkgs.contains(dep_name) {
        return false;
    }
    let pkg_tokens: Vec<&str> = pkg_name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let dep_tokens: Vec<&str> = dep_name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if pkg_tokens.len() >= 3 && dep_tokens.len() >= 3 {
        // Share the trailing 2 tokens (e.g. `-dim-ui`) OR share >= 2 positional tokens in a 3-token name (`new-ecro-1` vs `new-solt-1`)
        let pkg_tail = &pkg_tokens[pkg_tokens.len() - 2..];
        let dep_tail = &dep_tokens[dep_tokens.len() - 2..];
        if pkg_tail == dep_tail && pkg_tokens[0] != dep_tokens[0] {
            return true;
        }
        if pkg_tokens.len() == dep_tokens.len() {
            let matching_positions = pkg_tokens
                .iter()
                .zip(dep_tokens.iter())
                .filter(|(a, b)| a.eq_ignore_ascii_case(b))
                .count();
            if matching_positions >= 2 && matching_positions < pkg_tokens.len() {
                return true;
            }
        }
    }
    false
}
