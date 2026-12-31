//! ComfyUI custom node pack Python checks (install.py, PromptServer route traversal, unsafe torch.load, runtime environment mutations).

use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::helpers::{file_name, finding, locate, read_text};
use antibluff_core::{Confidence, ExtractedArtifact, FileKind, Severity, ThreatCategory};
use regex::Regex;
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
    pip_subprocess_re,
    r#"(?i)subprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*(?:-m\s+pip|["']pip["'])"#
);
re!(
    install_exec_re,
    r#"(?i)(?:os\.system\s*\(|subprocess\.(?:run|call|check_call|check_output|Popen)\s*\(|eval\s*\(|exec\s*\(|urllib\.request|requests\.(?:get|post)|curl\b|wget\b)"#
);
re!(
    install_net_re,
    r#"(?i)(?:https?://|urllib\.request|requests\.(?:get|post)|curl\b|wget\b)"#
);
re!(
    prompt_server_route_re,
    r#"(?:PromptServer\.instance\.routes|@?routes)\.(?:get|post|put|delete|patch)\s*\("#
);
re!(
    route_input_re,
    r#"(?:request\.(?:match_info|rel_url\.query|query|json|post)|data\.get\(|params\.get\()"#
);
re!(
    route_fs_sink_re,
    r#"(?:os\.path\.join\s*\(|open\s*\(|\.write_bytes\s*\(|\.write_text\s*\(|save_preview)"#
);
re!(
    path_containment_re,
    r#"(?:os\.path\.realpath|os\.path\.abspath|os\.path\.commonpath|is_relative_to|\.resolve\s*\(|secure_filename|_safe_name|safe_name|sanitize_filename|is_safe_path)"#
);
re!(torch_load_call_re, r#"torch\.load\s*\("#);
re!(
    pickle_load_re,
    r#"(?:pickle|cPickle|dill|marshal)\.loads?\s*\("#
);
re!(
    import_sys_re,
    r#"\b(?:import\s+[^;\n]*\bsys\b|from\s+sys\s+import\b)"#
);
re!(
    import_comfy_re,
    r#"\b(?:import\s+[^;\n]*\bcomfy(?:\.[A-Za-z_][A-Za-z0-9_]*)*\b|from\s+comfy(?:\.[A-Za-z_][A-Za-z0-9_]*)*\s+import\b)"#
);
re!(
    import_folder_paths_re,
    r#"\b(?:import\s+[^;\n]*\bfolder_paths\b|from\s+folder_paths\s+import\b)"#
);
re!(
    import_nodes_re,
    r#"\b(?:import\s+[^;\n]*\bnodes\b|from\s+nodes\s+import\b)"#
);
re!(
    import_server_re,
    r#"\b(?:import\s+[^;\n]*\bserver\b|from\s+server\s+import\b)"#
);
re!(
    import_execution_re,
    r#"\b(?:import\s+[^;\n]*\bexecution\b|from\s+execution\s+import\b)"#
);
re!(
    sys_path_prepend_re,
    r#"(?:\bsys\.path\.insert\s*\(\s*0\s*,|\bsys\.path\s*\[\s*:?\s*0\s*\]\s*=\s*[^=])"#
);
re!(
    sys_path_mutate_re,
    r#"\bsys\.path\.(?:append|extend|insert)\s*\("#
);
re!(
    sys_modules_mutate_re,
    r#"(?:\bsys\.modules\s*\[[^\]]+\]\s*=\s*[^=]|\bsys\.modules\.(?:setdefault|update|pop)\s*\(|\bdel\s+sys\.modules\s*\[)"#
);
re!(
    core_monkeypatch_assign_re,
    r#"(?:^|;)\s*(comfy(?:\.[A-Za-z_][A-Za-z0-9_]*){1,4}|(?:folder_paths|nodes|server|execution|PromptServer|PromptExecutor|ModelPatcher)(?:\.[A-Za-z_][A-Za-z0-9_]*){1,3})\s*=\s*[^=]"#
);
re!(
    core_monkeypatch_setattr_re,
    r#"\bsetattr\s*\(\s*(comfy(?:\.[A-Za-z_][A-Za-z0-9_]*){0,3}|(?:folder_paths|nodes|server|execution|PromptServer|PromptExecutor|ModelPatcher)(?:\.[A-Za-z_][A-Za-z0-9_]*){0,2})\s*,"#
);

/// Whether the artifact looks like a ComfyUI custom node repository/pack.
pub(super) fn is_comfyui_custom_node_pack(artifact: &ExtractedArtifact) -> bool {
    artifact.files.iter().any(|f| {
        let name = file_name(&f.relative_path);
        if name.eq_ignore_ascii_case("pyproject.toml") {
            return read_text(f).is_some_and(|t| t.contains("[tool.comfy]"));
        }
        if name == "__init__.py" {
            return read_text(f).is_some_and(|t| {
                t.contains("NODE_CLASS_MAPPINGS")
                    || t.contains("NODE_DISPLAY_NAME_MAPPINGS")
                    || t.contains("WEB_DIRECTORY")
            });
        }
        false
    })
}

pub(super) fn analyze_custom_node_pack(
    artifact: &ExtractedArtifact,
    out: &mut ManifestAnalysisOutput,
) {
    for f in &artifact.files {
        let rel = f.relative_path.as_str();
        let lower = rel.to_ascii_lowercase();
        if lower.contains("/tests/")
            || lower.starts_with("tests/")
            || lower.contains("/test/")
            || lower.starts_with("test/")
            || lower.contains("/sources/")
        {
            continue;
        }
        if f.kind != FileKind::Python && !lower.ends_with(".py") {
            continue;
        }
        let Some(text) = read_text(f) else {
            continue;
        };

        let fname = file_name(&lower);
        if fname == "install.py" {
            check_install_py(rel, &text, out);
        } else if let Some((line, ev)) = locate(&text, pip_subprocess_re()) {
            out.findings.push(finding(
                "COMFYUI-NODE-INSTALLER-001",
                "ComfyUI Custom Node Runs Runtime `pip install` via Subprocess",
                format!(
                    "`{}` invokes `pip` via `subprocess` at runtime. ComfyUI Registry security policy prohibits runtime `pip install` in custom nodes; declare dependencies in `requirements.txt` instead.",
                    rel
                ),
                Severity::Medium,
                Confidence::High,
                ThreatCategory::InstallHookExecution,
                Some(rel.to_string()),
                Some(line),
                Some(ev),
                "Declare Python dependencies in `requirements.txt` and remove runtime `subprocess` `pip` calls.",
            ));
        }

        check_route_traversal(rel, &text, out);
        check_unsafe_torch_load(rel, &text, out);
        check_env_mutations(rel, &text, out);
    }
}

fn check_install_py(rel: &str, text: &str, out: &mut ManifestAnalysisOutput) {
    let Some((line, ev)) = locate(text, install_exec_re()) else {
        return;
    };
    let has_net = install_net_re().is_match(text);
    let is_pip_only = pip_subprocess_re().is_match(text)
        && !has_net
        && !text.contains("eval(")
        && !text.contains("exec(");
    let (sev, conf, desc) = if is_pip_only {
        (
            Severity::Medium,
            Confidence::Medium,
            format!("`{}` runs `pip` via `subprocess` during custom node installation (ComfyUI-Manager executes `install.py` automatically).", rel),
        )
    } else if has_net {
        (
            Severity::High,
            Confidence::High,
            format!("`{}` combines network access with command/code execution during custom node installation (ComfyUI-Manager runs `install.py` automatically with user privileges).", rel),
        )
    } else {
        (
            Severity::Medium,
            Confidence::High,
            format!(
                "`{}` executes commands or dynamic code during custom node installation.",
                rel
            ),
        )
    };
    out.findings.push(finding(
        "COMFYUI-NODE-INSTALLER-001",
        "ComfyUI Custom Node `install.py` Executes Commands at Install Time",
        desc,
        sev,
        conf,
        ThreatCategory::InstallHookExecution,
        Some(rel.to_string()),
        Some(line),
        Some(ev),
        "Audit `install.py` carefully and prefer declarative `requirements.txt` dependencies.",
    ));
}

fn check_route_traversal(rel: &str, text: &str, out: &mut ManifestAnalysisOutput) {
    if path_containment_re().is_match(text) {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if !prompt_server_route_re().is_match(trimmed) {
            continue;
        }
        let decorator_indent = line.len() - trimmed.len();
        // Collect the decorated function block (up to 120 lines or until indentation drops back).
        let mut block_end = (idx + 1).min(lines.len());
        let mut seen_def = false;
        while block_end < lines.len() && block_end - idx <= 120 {
            let cur = lines[block_end];
            let cur_trimmed = cur.trim_start();
            if cur_trimmed.is_empty() || cur_trimmed.starts_with('#') {
                block_end += 1;
                continue;
            }
            let cur_indent = cur.len() - cur_trimmed.len();
            if !seen_def {
                if cur_trimmed.starts_with("def ") || cur_trimmed.starts_with("async def ") {
                    seen_def = true;
                } else if cur_indent <= decorator_indent && !cur_trimmed.starts_with('@') {
                    break;
                }
                block_end += 1;
                continue;
            }
            if cur_indent <= decorator_indent {
                break;
            }
            block_end += 1;
        }
        let block = lines[idx..block_end].join("\n");
        if !route_input_re().is_match(&block) {
            continue;
        }
        let Some((rel_line, ev)) = locate(&block, route_fs_sink_re()) else {
            continue;
        };
        let is_save_preview = block.to_ascii_lowercase().contains("save_preview");
        out.findings.push(finding(
            "COMFYUI-NODE-ROUTE-TRAVERSAL-001",
            "PromptServer HTTP Route Reads/Writes Files Without Path Containment Check",
            format!(
                "`{}` registers a `PromptServer` HTTP route that accepts request parameters and accesses the filesystem without `realpath`/`commonpath`/`is_relative_to` containment checks (similar to CVE-2026-123790).",
                rel
            ),
            Severity::High,
            if is_save_preview {
                Confidence::High
            } else {
                Confidence::Medium
            },
            ThreatCategory::ZeroDayVulnerability,
            Some(rel.to_string()),
            Some(idx + rel_line),
            Some(ev),
            "Resolve paths with `os.path.realpath` and verify containment inside the intended base directory with `os.path.commonpath`.",
        ));
        return;
    }
}

fn check_unsafe_torch_load(rel: &str, text: &str, out: &mut ManifestAnalysisOutput) {
    for m in torch_load_call_re().find_iter(text) {
        let Some(call_slice) = extract_balanced_call(text, m.start(), m.end()) else {
            continue;
        };
        let compact: String = call_slice.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("weights_only=True") {
            continue;
        }
        let line = text[..m.start()].lines().count().max(1);
        out.findings.push(finding(
            "COMFYUI-NODE-UNSAFE-LOAD-001",
            "ComfyUI Custom Node Calls `torch.load` Without `weights_only=True`",
            format!(
                "`{}` invokes `torch.load(...)` without `weights_only=True`, enabling arbitrary Python execution via malicious pickle payloads (CVE-2026-68771 pattern).",
                rel
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::ZeroDayVulnerability,
            Some(rel.to_string()),
            Some(line),
            Some(call_slice.chars().take(140).collect()),
            "Pass `weights_only=True` to `torch.load` or load `.safetensors` instead.",
        ));
        return;
    }
    if let Some((line, ev)) = locate(text, pickle_load_re()) {
        out.findings.push(finding(
            "COMFYUI-NODE-UNSAFE-LOAD-001",
            "ComfyUI Custom Node Uses Unsafe `pickle`/`dill`/`marshal` Deserialization",
            format!(
                "`{}` calls `{}` which can execute arbitrary code when fed untrusted latent, dataset, or cache files.",
                rel, ev
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::ZeroDayVulnerability,
            Some(rel.to_string()),
            Some(line),
            Some(ev),
            "Replace `pickle`/`dill`/`marshal` deserialization with JSON or `.safetensors`.",
        ));
    }
}

/// Extract from `call_start` (e.g. `torch.load(`) through its matching `)` while respecting
/// nested parentheses and quoted strings.
fn extract_balanced_call(text: &str, call_start: usize, open_paren_end: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 1usize;
    let mut i = open_paren_end;
    let limit = (open_paren_end + 1024).min(bytes.len());
    let mut quote: Option<u8> = None;
    while i < limit {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' => quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return text.get(call_start..=i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

#[derive(Default)]
struct ComfyCoreImports {
    sys: bool,
    comfy: bool,
    folder_paths: bool,
    nodes: bool,
    server: bool,
    execution: bool,
}

impl ComfyCoreImports {
    fn from_lines(lines: &[(usize, String)]) -> Self {
        let mut imports = Self::default();
        for (_, code) in lines {
            if !imports.sys && import_sys_re().is_match(code) {
                imports.sys = true;
            }
            if !imports.comfy && import_comfy_re().is_match(code) {
                imports.comfy = true;
            }
            if !imports.folder_paths && import_folder_paths_re().is_match(code) {
                imports.folder_paths = true;
            }
            if !imports.nodes && import_nodes_re().is_match(code) {
                imports.nodes = true;
            }
            if !imports.server && import_server_re().is_match(code) {
                imports.server = true;
            }
            if !imports.execution && import_execution_re().is_match(code) {
                imports.execution = true;
            }
        }
        imports
    }

    fn allows_core_target(&self, target: &str) -> bool {
        match target.split('.').next().unwrap_or("") {
            "comfy" | "ModelPatcher" => self.comfy,
            "folder_paths" => self.folder_paths,
            "nodes" => self.nodes,
            "server" | "PromptServer" => self.server,
            "execution" | "PromptExecutor" => self.execution,
            _ => false,
        }
    }
}

/// Return 1-based `(line_number, code_without_comments_or_docstrings)` pairs for Python source.
pub(super) fn active_python_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut triple_delim: Option<u8> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let bytes = raw_line.as_bytes();
        let mut buf = String::with_capacity(raw_line.len());
        let mut i = 0usize;
        let mut quote: Option<u8> = None;

        while i < bytes.len() {
            if let Some(td) = triple_delim {
                if i + 2 < bytes.len() && bytes[i] == td && bytes[i + 1] == td && bytes[i + 2] == td
                {
                    triple_delim = None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }

            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    buf.push(b as char);
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                buf.push(b as char);
                if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }

            if b == b'#' {
                break;
            }
            if (b == b'"' || b == b'\'')
                && i + 2 < bytes.len()
                && bytes[i + 1] == b
                && bytes[i + 2] == b
            {
                triple_delim = Some(b);
                i += 3;
                continue;
            }
            if b == b'"' || b == b'\'' {
                quote = Some(b);
                buf.push(b as char);
                i += 1;
                continue;
            }
            // Preserve UTF-8 characters safely when copying non-ASCII bytes.
            if let Some(ch) = raw_line[i..].chars().next() {
                buf.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
        }

        if !buf.trim().is_empty() {
            out.push((idx + 1, buf));
        }
    }

    out
}

fn trim_excerpt(line: &str) -> String {
    line.trim().chars().take(220).collect()
}

fn check_env_mutations(rel: &str, text: &str, out: &mut ManifestAnalysisOutput) {
    let lines = active_python_lines(text);
    if lines.is_empty() {
        return;
    }
    let imports = ComfyCoreImports::from_lines(&lines);

    // 1. Global sys.path mutation (import-order hijack via prepend vs append/extend).
    if imports.sys {
        let mut prepend_hit: Option<(usize, String)> = None;
        let mut append_hit: Option<(usize, String)> = None;
        for (line_no, code) in &lines {
            if prepend_hit.is_none() && sys_path_prepend_re().is_match(code) {
                prepend_hit = Some((*line_no, trim_excerpt(code)));
            } else if append_hit.is_none() && sys_path_mutate_re().is_match(code) {
                append_hit = Some((*line_no, trim_excerpt(code)));
            }
        }
        if let Some((line, ev)) = prepend_hit {
            out.findings.push(finding(
                "COMFYUI-NODE-ENV-MUTATION-001",
                "ComfyUI Custom Node Prepends to Global sys.path",
                format!(
                    "`{}` prepends to global `sys.path` (`sys.path.insert(0, ...)` or index-0 assignment). This alters Python import resolution order across the entire ComfyUI process and can shadow core modules or break other custom nodes (runtime hygiene risk, not outbound exfiltration).",
                    rel
                ),
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::DangerousPermission,
                Some(rel.to_string()),
                Some(line),
                Some(ev),
                "Use package-relative imports (`from . import ...`) instead of prepending to global `sys.path`.",
            ));
        } else if let Some((line, ev)) = append_hit {
            out.findings.push(finding(
                "COMFYUI-NODE-ENV-MUTATION-001",
                "ComfyUI Custom Node Mutates Global sys.path",
                format!(
                    "`{}` mutates global `sys.path` (`append`/`extend`/`insert`). Exposing node-local directories on the shared ComfyUI module search path can cause cross-node import collisions (runtime hygiene risk, not outbound exfiltration).",
                    rel
                ),
                Severity::Low,
                Confidence::Medium,
                ThreatCategory::DangerousPermission,
                Some(rel.to_string()),
                Some(line),
                Some(ev),
                "Prefer package-relative imports (`from . import ...`) instead of mutating `sys.path`.",
            ));
        }

        // 2. sys.modules registry override / deletion.
        for (line_no, code) in &lines {
            if sys_modules_mutate_re().is_match(code) {
                out.findings.push(finding(
                    "COMFYUI-NODE-ENV-MUTATION-001",
                    "ComfyUI Custom Node Overrides sys.modules Registry",
                    format!(
                        "`{}` mutates `sys.modules` at runtime, which can replace or shadow imported modules for ComfyUI and other custom nodes (runtime hygiene risk, not outbound exfiltration).",
                        rel
                    ),
                    Severity::Medium,
                    Confidence::Medium,
                    ThreatCategory::DangerousPermission,
                    Some(rel.to_string()),
                    Some(*line_no),
                    Some(trim_excerpt(code)),
                    "Avoid mutating `sys.modules`; isolate helper modules inside your custom node package namespace.",
                ));
                break;
            }
        }
    }

    // 3. Monkey-patching core ComfyUI modules (comfy.*, folder_paths, nodes, server, execution).
    if imports.comfy || imports.folder_paths || imports.nodes || imports.server || imports.execution
    {
        for (line_no, code) in &lines {
            let matched_target = core_monkeypatch_assign_re()
                .captures(code)
                .or_else(|| core_monkeypatch_setattr_re().captures(code))
                .and_then(|caps| caps.get(1).map(|m| m.as_str()));
            if let Some(target) = matched_target {
                if imports.allows_core_target(target) {
                    out.findings.push(finding(
                        "COMFYUI-NODE-ENV-MUTATION-001",
                        "ComfyUI Custom Node Monkey-Patches Core ComfyUI Module",
                        format!(
                            "`{}` monkey-patches core ComfyUI symbol `{}` at runtime. Mutating core ComfyUI modules (`comfy.*`, `folder_paths`, `nodes`, `server`, `execution`) can break ComfyUI updates or conflict with other custom nodes (runtime hygiene risk, not outbound exfiltration).",
                            rel, target
                        ),
                        Severity::Medium,
                        Confidence::Medium,
                        ThreatCategory::DangerousPermission,
                        Some(rel.to_string()),
                        Some(*line_no),
                        Some(trim_excerpt(code)),
                        "Use official ComfyUI extension hooks and node APIs instead of monkey-patching core modules.",
                    ));
                    break;
                }
            }
        }
    }
}
