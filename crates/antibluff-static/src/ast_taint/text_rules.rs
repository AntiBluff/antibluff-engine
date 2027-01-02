//! Text-level composite rules, role capping, snippet and focus-window helpers.

mod helpers;
mod skill_hazards;

use antibluff_core::{Confidence, FileRole, Finding, Severity};

pub use helpers::EndpointClass;
pub(super) use helpers::{
    extract_large_bundle_focus_window, extract_node_snippet, truncate_snippet,
};
pub(super) use skill_hazards::detect_compact_skill_tool_hazards;

fn has_ident_token(lower: &str, name: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(name) {
        let start = offset + rel;
        let end = start + name.len();
        let left_ok = start == 0 || {
            let prev = bytes[start - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        let right_ok = end == bytes.len() || {
            let next = bytes[end];
            !(next.is_ascii_alphanumeric() || next == b'_')
        };
        if left_ok && right_ok {
            return true;
        }
        offset = end;
    }
    false
}

fn has_call_token(lower: &str, name: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(name) {
        let start = offset + rel;
        let end = start + name.len();
        let left_ok = start == 0 || {
            let prev = bytes[start - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        if left_ok && lower[end..].trim_start().starts_with('(') {
            return true;
        }
        offset = end;
    }
    false
}

/// Dangerous primitives that are never acceptable in any `.pth` startup hook,
/// regardless of filename.
fn has_unconditional_dangerous_pth_primitive(lower: &str) -> bool {
    lower.contains("os.system")
        || lower.contains("os.popen")
        || lower.contains("os.exec")
        || lower.contains("os.spawn")
        || lower.contains("os.startfile")
        || lower.contains("os.fork")
        || lower.contains("subprocess")
        || lower.contains("pty.")
        || lower.contains("spawn")
        || lower.contains("urllib")
        || lower.contains("requests")
        || lower.contains("httpx")
        || lower.contains("aiohttp")
        || lower.contains("socket")
        || lower.contains("http:")
        || lower.contains("https:")
        || lower.contains("curl ")
        || lower.contains("wget ")
        || lower.contains("base64")
        || lower.contains("b64decode")
        || lower.contains("b85decode")
        || lower.contains("a85decode")
        || lower.contains("fromhex")
        || lower.contains("zlib")
        || lower.contains("lzma")
        || lower.contains("bz2")
        || lower.contains("gzip")
        || lower.contains("marshal")
        || lower.contains("pickle")
        || has_ident_token(lower, "codecs")
        || has_ident_token(lower, "ctypes")
        || has_ident_token(lower, "cffi")
        || has_ident_token(lower, "builtins")
        || has_ident_token(lower, "__builtins__")
        || has_ident_token(lower, "shutil")
        || has_ident_token(lower, "exec")
        || has_ident_token(lower, "eval")
        || has_call_token(lower, "compile")
        || has_call_token(lower, "getattr")
        || has_call_token(lower, "globals")
        || has_call_token(lower, "chr")
}

/// Returns true when a `.pth` line or file contains inline dangerous execution,
/// dynamic-loading, decoding, reflection, or network primitives.
pub(crate) fn has_dangerous_pth_primitive(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    has_unconditional_dangerous_pth_primitive(&lower)
        || has_ident_token(&lower, "importlib")
        || has_call_token(&lower, "__import__")
}

/// Extracts all literal string module names passed to `__import__(...)` in a line.
/// Returns `None` if any `__import__(` call uses a computed or non-literal argument.
fn extract_dunder_import_targets(lower_line: &str) -> Option<Vec<String>> {
    let bytes = lower_line.as_bytes();
    let needle = "__import__";
    let mut targets = Vec::new();
    let mut offset = 0;

    while let Some(rel) = lower_line[offset..].find(needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || {
            let prev = bytes[start - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        offset = end;
        if !left_ok {
            continue;
        }
        let after = lower_line[offset..].trim_start();
        let Some(inside_paren) = after.strip_prefix('(') else {
            continue;
        };
        let arg = inside_paren.trim_start();
        let quote = arg.chars().next().filter(|&c| c == '\'' || c == '"')?;
        let rest = &arg[1..];
        let end_quote = rest.find(quote)?;
        let target = &rest[..end_quote];
        let trailing = rest[end_quote + 1..].trim_start();
        if !(trailing.starts_with(')') || trailing.starts_with(',')) {
            return None;
        }
        if target.is_empty()
            || !target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return None;
        }
        targets.push(target.to_string());
    }

    Some(targets)
}

/// Extracts module names from the leading `import ...` clause of a `.pth` line and
/// rejects lines that smuggle additional `import`/`from` statements after `;`.
fn extract_pth_import_modules(lower_line: &str) -> Option<Vec<String>> {
    let mut stmts = lower_line.split(';');
    let first = stmts.next()?.trim();
    let rest = first
        .strip_prefix("import ")
        .or_else(|| first.strip_prefix("import\t"))?
        .trim();
    if rest.is_empty() {
        return None;
    }
    for stmt in stmts {
        let s = stmt.trim();
        if s.starts_with("import ")
            || s.starts_with("import\t")
            || s.starts_with("from ")
            || s.starts_with("from\t")
        {
            return None;
        }
    }

    let mut modules = Vec::new();
    for item in rest.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return None;
        }
        let mod_name = item.split_whitespace().next()?;
        if !mod_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return None;
        }
        modules.push(mod_name.to_string());
    }
    Some(modules)
}

fn is_safe_distutils_precedence_line(lower_line: &str) -> bool {
    if has_ident_token(lower_line, "importlib") {
        return false;
    }
    let Some(mods) = extract_pth_import_modules(lower_line) else {
        return false;
    };
    if !mods
        .iter()
        .all(|m| matches!(m.as_str(), "os" | "sys" | "_distutils_hack"))
    {
        return false;
    }
    let Some(targets) = extract_dunder_import_targets(lower_line) else {
        return false;
    };
    if !targets.iter().all(|t| t == "_distutils_hack") {
        return false;
    }
    lower_line.contains("_distutils_hack")
        && (lower_line.contains(".add_shim()") || lower_line == "import _distutils_hack")
}

fn is_safe_virtualenv_line(lower_line: &str) -> bool {
    let normalized: Vec<&str> = lower_line.split_whitespace().collect();
    normalized == ["import", "_virtualenv"]
}

fn is_safe_coverage_line(lower_line: &str) -> bool {
    if has_ident_token(lower_line, "importlib") {
        return false;
    }
    let Some(mods) = extract_pth_import_modules(lower_line) else {
        return false;
    };
    if !mods
        .iter()
        .all(|m| matches!(m.as_str(), "os" | "sys" | "coverage"))
    {
        return false;
    }
    let Some(targets) = extract_dunder_import_targets(lower_line) else {
        return false;
    };
    if !targets.iter().all(|t| t == "coverage") {
        return false;
    }
    lower_line.contains("coverage") && lower_line.contains(".process_startup()")
}

fn is_safe_nspkg_line(lower_line: &str) -> bool {
    if lower_line.contains("import_module") {
        return false;
    }
    let Some(mods) = extract_pth_import_modules(lower_line) else {
        return false;
    };
    if !mods
        .iter()
        .all(|m| matches!(m.as_str(), "sys" | "types" | "os" | "importlib"))
    {
        return false;
    }
    let Some(targets) = extract_dunder_import_targets(lower_line) else {
        return false;
    };
    if !targets
        .iter()
        .all(|t| matches!(t.as_str(), "importlib.util" | "importlib.machinery"))
    {
        return false;
    }
    lower_line.contains("sys.modules.setdefault(")
        && (lower_line.contains("types.moduletype(")
            || lower_line.contains("importlib.util.module_from_spec("))
}

fn is_safe_self_shim_line(lower_line: &str, pth_stem: &str) -> bool {
    if has_ident_token(lower_line, "importlib") {
        return false;
    }
    let Some(mods) = extract_pth_import_modules(lower_line) else {
        return false;
    };
    if !mods
        .iter()
        .all(|m| m == "os" || m == "sys" || m == pth_stem)
    {
        return false;
    }
    let Some(targets) = extract_dunder_import_targets(lower_line) else {
        return false;
    };
    if targets.is_empty() || !targets.iter().all(|t| t == pth_stem) {
        return false;
    }
    lower_line.contains(".auto_install()")
        || lower_line.contains(".install()")
        || lower_line.contains(".init()")
        || lower_line.contains(".hook()")
}

/// Check whether a Python `.pth` file is a benign packaging/startup shim (e.g. `distutils-precedence.pth`,
/// `coverage.pth`, `_virtualenv.pth`, `*-nspkg.pth`, or an env-gated `__import__("<pkg>").auto_install()` hook
/// with zero shell, subprocess, reflection, network, or payload-encoding primitives).
pub fn is_benign_python_pth(relative_path: &str, text: &str) -> bool {
    let exec_lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("import ") || line.starts_with("import\t"))
        .map(|line| line.to_ascii_lowercase())
        .collect();
    if exec_lines.is_empty() {
        return true;
    }

    // Evaluate dangerous primitives before any filename allowlist so spoofed filenames
    // (`coverage.pth`, `_virtualenv.pth`, etc.) cannot bypass detection.
    let lower_text = text.to_ascii_lowercase();
    if has_unconditional_dangerous_pth_primitive(&lower_text) {
        return false;
    }

    let normalized_path = relative_path.replace('\\', "/").to_ascii_lowercase();
    let fname = normalized_path
        .rsplit('/')
        .next()
        .unwrap_or(&normalized_path);

    if fname == "distutils-precedence.pth" {
        return exec_lines
            .iter()
            .all(|line| is_safe_distutils_precedence_line(line));
    }
    if fname == "_virtualenv.pth" {
        return exec_lines.iter().all(|line| is_safe_virtualenv_line(line));
    }
    if fname == "coverage.pth" || fname == "a1_coverage.pth" {
        return exec_lines.iter().all(|line| is_safe_coverage_line(line));
    }
    if fname == "nspkg.pth" || fname.ends_with("-nspkg.pth") {
        return exec_lines.iter().all(|line| is_safe_nspkg_line(line));
    }

    let pth_stem = fname
        .strip_suffix(".pth")
        .unwrap_or(fname)
        .replace('-', "_");
    !pth_stem.is_empty()
        && exec_lines
            .iter()
            .all(|line| is_safe_self_shim_line(line, &pth_stem))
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
        if changed {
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
