//! Text-level composite rules, role capping, snippet and focus-window helpers.

mod helpers;
mod skill_hazards;

use antibluff_core::{Confidence, FileRole, Finding, Severity};

pub use helpers::EndpointClass;
pub(super) use helpers::{
    extract_large_bundle_focus_window, extract_node_snippet, truncate_snippet,
};
pub(super) use skill_hazards::detect_compact_skill_tool_hazards;

/// Check whether a Python `.pth` file is a benign packaging/startup shim (e.g. `distutils-precedence.pth`,
/// `coverage.pth`, `_virtualenv.pth`, `nspkg.pth`, or an env-gated `__import__("<pkg>").auto_install()` hook
/// with zero shell, subprocess, network, or payload-encoding primitives).
pub fn is_benign_python_pth(relative_path: &str, text: &str) -> bool {
    let lower_path = relative_path.to_ascii_lowercase();
    if lower_path.contains("distutils-precedence.pth")
        || lower_path.contains("coverage.pth")
        || lower_path.contains("_virtualenv.pth")
        || lower_path.contains("nspkg.pth")
    {
        return true;
    }
    let lower_text = text.to_ascii_lowercase();
    let has_dangerous_pth_primitive = lower_text.contains("os.system")
        || lower_text.contains("os.popen")
        || lower_text.contains("subprocess")
        || lower_text.contains("pty.")
        || lower_text.contains("spawn")
        || lower_text.contains("urllib")
        || lower_text.contains("requests")
        || lower_text.contains("socket")
        || lower_text.contains("http:")
        || lower_text.contains("https:")
        || lower_text.contains("base64")
        || lower_text.contains("b64decode")
        || lower_text.contains("fromhex")
        || lower_text.contains("zlib")
        || lower_text.contains("lzma")
        || lower_text.contains("marshal")
        || lower_text.contains("eval(")
        || lower_text.contains("compile(");
    if has_dangerous_pth_primitive {
        return false;
    }
    let fname = lower_path.rsplit('/').next().unwrap_or(&lower_path);
    let pth_stem = fname
        .strip_suffix(".pth")
        .unwrap_or(fname)
        .replace('-', "_");
    !pth_stem.is_empty()
        && lower_text.contains(&format!("__import__(\"{}\")", pth_stem))
        && (lower_text.contains(".auto_install()")
            || lower_text.contains(".install()")
            || lower_text.contains(".init()"))
}

/// `getattr(os, "getuid", fallback)` with the name written out is `os.getuid`: the code says
/// what it reaches, and that is how portable code asks for a function some platforms lack.
/// It is reflection worth reporting only when the name is computed, or names a member that
/// starts a process.
pub(super) fn getattr_os_names_a_harmless_member(callee: &str) -> bool {
    const STARTS_A_PROCESS: &[&str] = &["system", "popen", "startfile", "fork", "forkpty"];
    let Some(rest) = callee.split("getattr(os,").nth(1) else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
        return false;
    };
    let Some(name) = rest[1..].split(quote).next() else {
        return false;
    };
    // The literal must be the whole argument: `"sys" + x` is a computed name.
    let after = rest[1 + name.len()..].get(1..).unwrap_or("").trim_start();
    if !(after.starts_with(',') || after.starts_with(')')) {
        return false;
    }
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !STARTS_A_PROCESS.contains(&name)
        && !name.starts_with("exec")
        && !name.starts_with("spawn")
        && !name.starts_with("posix_spawn")
}

/// `reflection_call(getattr(import_module(x), y))` or `dynamic_import(importlib.import_module)`
/// with nothing in the expression that hides or pins what is being reached: no `__import__`,
/// no decoding, no process, socket or loader module.
pub(super) fn is_plain_name_lookup(signal: &str) -> bool {
    const HIDES_OR_REACHES: &[&str] = &[
        "__import__",
        "builtins",
        "globals(",
        "sys.modules",
        "subprocess",
        "ctypes",
        "socket",
        "urllib",
        "requests",
        "fromhex",
        "b64decode",
        "[::-1]",
        "chr(",
        "\\x",
        "getattr(os,",
        "\"os\"",
        "'os'",
    ];
    let Some(inner) = signal
        .strip_prefix("reflection_call(")
        .or_else(|| signal.strip_prefix("dynamic_import("))
    else {
        return false;
    };
    inner.contains("import_module") && !HIDES_OR_REACHES.iter().any(|h| inner.contains(h))
}

/// Compiled / bundled output (`dist/`, `build/`, `umd/`, `*.min.js`, hashed chunks).
/// A bundler concatenates unrelated modules into one file and often one scope, so a source and
/// a sink co-occurring there says far less than the same pair in a hand-written module.
pub fn is_dist_or_bundle_path(relative_path: &str) -> bool {
    let lower = relative_path.replace('\\', "/").to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    let in_build_dir = lower.split('/').any(|seg| {
        matches!(
            seg,
            "dist" | "build" | "umd" | "bundles" | "_bundles" | ".next"
        )
    });
    in_build_dir
        || fname.ends_with(".min.js")
        || fname.ends_with(".bundle.js")
        || fname.ends_with(".chunk.js")
        || fname.ends_with(".prod.js")
        || crate::deobfuscate::is_hashed_or_vendor_bundle_path(relative_path)
}

/// Severity of a co-occurrence-only (no traced argument flow) taint finding: `High` in
/// hand-written code, `Medium` inside build artifacts where co-occurrence is structural noise.
pub(super) fn co_occurrence_severity(relative_path: &str) -> Severity {
    if is_dist_or_bundle_path(relative_path) {
        Severity::Medium
    } else {
        Severity::High
    }
}

/// Marker appended to findings lowered by `cap_findings_for_non_delivery_role`. Consumed by
/// the corroboration rule (`antibluff-engine`): a finding the role system judged "not executed
/// by package consumers" is not a second signal that can block a package.
pub const ROLE_CAPPED_MARK: &str = "[Severity capped: file role is";

/// Cap severity/confidence of findings in non-delivery files (see `FileRole::is_non_delivery`).
///
/// Capped findings land at `Medium/Medium`: they add score and context but are never *strong*,
/// so a credential-looking fixture under `test/` cannot put a package into review by itself.
pub fn cap_findings_for_non_delivery_role(findings: &mut [Finding], role: FileRole) {
    for f in findings.iter_mut() {
        let mut changed = false;
        if f.severity > Severity::Medium {
            f.severity = Severity::Medium;
            changed = true;
        }
        if f.confidence > Confidence::Medium {
            f.confidence = Confidence::Medium;
            changed = true;
        }
        if (changed || (f.severity >= Severity::Medium && f.confidence >= Confidence::Medium))
            && !f.description.contains(ROLE_CAPPED_MARK)
        {
            f.description.push_str(&format!(
                "\n\n{} {:?}, which is not executed by package consumers.]",
                ROLE_CAPPED_MARK, role
            ));
        }
    }
}

/// Check whether an sdist-only `setup.py` (`pycurl`, `secp256k1`, `future`) is a C-extension autotools / `curl-config` / `sdist upload` build script
/// without any shells, obfuscated payloads, or HTTP/socket exfiltration calls.
pub(super) fn is_autotools_or_curl_config_setup_py(source_code: &str) -> bool {
    let lower = source_code.to_ascii_lowercase();
    if lower.contains("powershell")
        || lower.contains("cmd.exe")
        || lower.contains("/bin/sh")
        || lower.contains("/bin/bash")
        || lower.contains("/dev/tcp")
        || lower.contains("b64decode")
        || lower.contains("fromhex")
        || lower.contains("requests.post")
        || lower.contains("requests.get")
        || lower.contains("urllib.request")
        || lower.contains("socket.socket")
        || lower.contains("os.startfile")
        || lower.contains("pty.spawn")
        || lower.contains("whoami")
        || lower.contains("getpass.getuser")
    {
        return false;
    }
    lower.contains("curl-config")
        || lower.contains("autoreconf")
        || (lower.contains("setup.py sdist") && !lower.contains("setuptools.command.install"))
}
