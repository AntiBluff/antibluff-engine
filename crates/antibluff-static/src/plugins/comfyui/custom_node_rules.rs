//! ComfyUI custom node pack Python checks (install.py, PromptServer route traversal, unsafe torch.load).

use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::helpers::{
    cap_file_findings, file_name, finding, has_primary_delivery_files, locate, read_text,
};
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
    let has_primary = has_primary_delivery_files(artifact);
    for f in &artifact.files {
        let rel = f.relative_path.as_str();
        let lower = rel.to_ascii_lowercase();
        if lower.contains("/sources/") || lower.starts_with("sources/") {
            continue;
        }
        if f.kind != FileKind::Python && !lower.ends_with(".py") {
            continue;
        }
        let Some(text) = read_text(f) else {
            continue;
        };

        let mut file_out = ManifestAnalysisOutput::default();
        let fname = file_name(&lower);
        if fname == "install.py" {
            check_install_py(rel, &text, &mut file_out);
        } else if let Some((line, ev)) = locate(&text, pip_subprocess_re()) {
            file_out.findings.push(finding(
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

        check_route_traversal(rel, &text, &mut file_out);
        check_unsafe_torch_load(rel, &text, &mut file_out);

        cap_file_findings(rel, f.kind, has_primary, &mut file_out.findings);
        out.findings.append(&mut file_out.findings);
        out.suspicious_slices
            .append(&mut file_out.suspicious_slices);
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
