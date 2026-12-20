//! npm lifecycle hook command classification (native-build toolchains, local builds).

mod toolchain;

pub use toolchain::is_native_build_toolchain_command;
pub(super) use toolchain::main_reexports_existing_local_modules;

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

/// Title suffix of a lifecycle-hook finding whose command only runs the native-addon build
/// toolchain. Such a hook is reported, but it is how every compiled package installs: it is not
/// a signal that backs a doubt about the package's code.
pub const NATIVE_BUILD_HOOK_SUFFIX: &str = " (native build toolchain)";

/// Whether a lifecycle hook command runs the package's own `main`/`bin` entrypoint (e.g.
/// `"postinstall": "node index.js"` when `main` is `index.js`).
pub(super) fn runs_package_main_entrypoint(cmd_lower: &str, doc: &Value) -> bool {
    let mut parts = cmd_lower.split_whitespace();
    if parts.next() != Some("node") {
        return false;
    }
    let Some(target) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let target = target.trim_start_matches("./");
    let mut entrypoints: Vec<String> = Vec::new();
    if let Some(m) = doc.get("main").and_then(Value::as_str) {
        entrypoints.push(m.trim_start_matches("./").to_ascii_lowercase());
    }
    match doc.get("bin") {
        Some(Value::String(b)) => {
            entrypoints.push(b.trim_start_matches("./").to_ascii_lowercase());
        }
        Some(Value::Object(m)) => {
            for v in m.values() {
                if let Some(b) = v.as_str() {
                    entrypoints.push(b.trim_start_matches("./").to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
    if entrypoints.is_empty() {
        entrypoints.push("index.js".to_string());
    }
    entrypoints.iter().any(|e| e == target)
}

/// `node -e` that only writes or makes directories under the package (no network, no process,
/// no `eval`/`Function`, no reading outside). A `prepare` that stamps `type: commonjs` into
/// `out/cjs/package.json` is a build step, not an install-time payload.
pub(super) fn node_e_is_local_build_write(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let Some(rest) = lower.find("node -e").map(|i| &lower[i + "node -e".len()..]) else {
        return false;
    };
    const FORBIDDEN: &[&str] = &[
        "child_process",
        "spawn(",
        "exec(",
        "execsync",
        "execfile",
        "fork(",
        "eval(",
        "function(",
        "fetch(",
        "http.",
        "https.",
        "net.",
        "dgram.",
        "axios",
        "got(",
        "curl ",
        "wget ",
        "process.env",
        "os.homedir",
        "os.userinfo",
        "/etc/",
        "../",
        "..\\",
    ];
    if FORBIDDEN.iter().any(|p| rest.contains(p)) {
        return false;
    }
    // A read is inside the package only when it names a relative path: an absolute,
    // home-relative, or parent-escaping read target is outside the build. Dual-publish
    // builds legitimately copy one sibling file (`fs.readFileSync('index.mjs')` ->
    // `writeFileSync('index.cjs')`); blanket-banning every read made every one of them a
    // high-risk hook.
    static OUTSIDE_READ_RE: OnceLock<Regex> = OnceLock::new();
    let outside_re = OUTSIDE_READ_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:require\(\s*['"](?:fs|node:fs)['"]\s*\)\s*\.)?(?:promises\.)?(?:readfilesync|readfile|readstream)\s*\(\s*['"`](?:/|~|\.\.[/\\])"#,
        )
        .expect("valid outside read regex")
    });
    if outside_re.is_match(rest) {
        return false;
    }
    const WRITES: &[&str] = &[
        "writefilesync",
        "writestream",
        "mkdirsync",
        "mkdir(",
        "copyfilesync",
        "chmodsync",
        "chmod(",
        "renamesync",
        "appendfilesync",
        "fs.write",
        "fs.promises.write",
        "fs.promises.mkdir",
    ];
    WRITES.iter().any(|p| rest.contains(p))
}

/// `node -e "try{require('./postinstall')}catch(e){}"` is an inline wrapper around a local
/// script, not inline code of its own; return the referenced local script if that is all it does.
pub(super) fn inline_node_local_require_target(cmd: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"^node\s+-e\s+["']?\s*(?:try\s*\{\s*)?require\(\s*['"](\.{1,2}/[\w./-]+)['"]\s*\)\s*;?\s*(?:\}\s*catch\s*(?:\(\s*\w*\s*\))?\s*\{\s*\})?\s*;?\s*["']?\s*$"#,
        )
        .expect("valid inline require regex")
    });
    re.captures(cmd.trim())
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}
