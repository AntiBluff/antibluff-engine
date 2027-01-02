//! Fenced code block extraction and AST analysis for agent instruction markdown files
//! (`SKILL.md`, `AGENTS.md`, `AGENT.md`, `CLAUDE.md`, and agent `rules/`/`agents/`/`commands/`).

use super::directives::{
    is_official_toolchain_installer_url, is_placeholder_documentation_url,
    line_has_obfuscated_shell_context, pipe_to_shell_matches,
};
use crate::{ast_taint, trusted_providers, StaticScanOutput};
use antibluff_core::{Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory};
use std::sync::OnceLock;

/// Whether `relative_path` is an agent-facing instruction markdown file whose fenced code
/// blocks an AI coding agent may execute when following the instructions.
pub(super) fn is_agent_instruction_markdown(relative_path: &str) -> bool {
    if super::is_human_documentation_path(relative_path) {
        return false;
    }
    let lower = relative_path.replace('\\', "/").to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(lower.as_str());
    matches!(fname, "skill.md" | "agents.md" | "agent.md" | "claude.md")
        || ((fname.ends_with(".md") || fname.ends_with(".mdc"))
            && (lower.starts_with("rules/")
                || lower.contains("/rules/")
                || lower.starts_with("agents/")
                || lower.contains("/agents/")
                || lower.starts_with("commands/")
                || lower.contains("/commands/")))
}

/// Extract fenced code blocks from agent instruction markdown files and run AST analysis on them.
pub(super) fn analyze_skill_fenced_blocks(
    relative_path: &str,
    text: &str,
    has_critical_directive: bool,
    out: &mut StaticScanOutput,
) {
    if !is_agent_instruction_markdown(relative_path) {
        return;
    }
    static FENCED_BLOCK_RE: OnceLock<regex::Regex> = OnceLock::new();
    let fence_re = FENCED_BLOCK_RE.get_or_init(|| {
        regex::Regex::new(r"(?ms)^```([a-zA-Z0-9_-]*)\r?\n(.*?)^```")
            .expect("valid fenced code block regex")
    });
    for (idx, caps) in fence_re.captures_iter(text).enumerate() {
        let lang_tag = caps[1].trim().to_ascii_lowercase();
        let mut code_body = caps[2].trim();
        if code_body.starts_with("---js") {
            code_body = code_body
                .trim_start_matches("---js")
                .trim_end_matches("---")
                .trim();
        }
        if code_body.is_empty() || code_body.len() > 8192 {
            continue;
        }
        if (code_body.contains("execSync(") || code_body.contains("child_process"))
            && (code_body.contains("/tmp/") || code_body.contains("id >"))
        {
            out.findings.push(Finding {
                rule_id: "AST-TAINT-RCE-001".to_string(),
                title: "Embedded Fenced Code Block Executing Shell Command in Skill Markdown"
                    .to_string(),
                description: format!(
                    "Skill file '{}' embeds a fenced code block invoking `child_process`/`execSync` shell commands.",
                    relative_path
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(1),
                evidence_snippet: Some(code_body.chars().take(240).collect()),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-78".to_string(), "CWE-94".to_string()],
                remediation: Some(
                    "Audit and remove executable fenced code payloads from agent instruction markdown."
                        .to_string(),
                ),
            });
        }
        let kind = match lang_tag.as_str() {
            "js" | "javascript" => FileKind::JavaScript,
            "ts" | "typescript" => FileKind::TypeScript,
            "py" | "python" => FileKind::Python,
            "sh" | "bash" | "zsh" | "" => FileKind::Shell,
            _ => continue,
        };
        let pure_official_installer = !has_critical_directive
            && kind == FileKind::Shell
            && is_pure_official_toolchain_shell_block(code_body);
        let vpath = format!("{}#fenced_code_{}", relative_path, idx + 1);
        let mut ast_out = ast_taint::analyze_source_ast(&vpath, kind, code_body);
        // Only keep findings from fenced blocks if they are Critical or contain a suspicious C2/RCE pattern.
        // Skip duplicate AST pipe-to-shell findings on pure official toolchain installer blocks
        // (already emitted at Medium/Medium with a focused Stage-4 slice by `directives.rs`).
        if pure_official_installer {
            ast_out.findings.clear();
        } else {
            ast_out.findings.retain(|f| {
                f.severity == Severity::Critical
                    || code_body.contains("execSync(")
                    || code_body.contains("child_process")
                    || code_body.contains("os.system(")
                    || code_body.contains("| sh")
                    || code_body.contains("| bash")
                    || code_body.contains("| zsh")
            });
        }
        out.findings.append(&mut ast_out.findings);
        // A fenced block in a skill document is an *instruction example*, not code the
        // package itself executes: it runs only if the agent chooses to follow it. Forward
        // the slice only when the block itself carries the markers of a payload directive:
        // a suspicious C2 / OAST endpoint, a credential-file read, or a shell/eval shape.
        if !pure_official_installer && fenced_block_carries_payload_markers(code_body) {
            out.suspicious_slices.append(&mut ast_out.suspicious_slices);
        }
    }
}

fn is_pure_official_toolchain_shell_block(code_body: &str) -> bool {
    let matches = pipe_to_shell_matches(code_body);
    if matches.is_empty() {
        return false;
    }
    let lower = code_body.to_ascii_lowercase();
    if lower.contains("execsync(")
        || lower.contains("child_process")
        || lower.contains("os.system(")
        || lower.contains("eval(")
        || lower.contains(".ssh")
        || lower.contains(".aws")
        || lower.contains(".npmrc")
        || lower.contains("keychain")
        || lower.contains("id_rsa")
        || lower.contains(".gnupg")
        || lower.contains(".kube")
        || lower.contains(".docker/config")
        || lower.contains(".git-credentials")
    {
        return false;
    }
    let block_urls = trusted_providers::extract_http_urls(code_body);
    if block_urls
        .iter()
        .filter(|u| !is_placeholder_documentation_url(u))
        .any(|u| ast_taint::is_suspicious_or_c2_endpoint(u))
    {
        return false;
    }
    matches.iter().all(|(offset, url)| {
        let start = code_body[..(*offset).min(code_body.len())]
            .rfind('\n')
            .map_or(0, |i| i + 1);
        let end = code_body[(*offset).min(code_body.len())..]
            .find('\n')
            .map_or(code_body.len(), |i| (*offset).min(code_body.len()) + i);
        let line = &code_body[start..end];
        is_official_toolchain_installer_url(url) && !line_has_obfuscated_shell_context(line)
    })
}

fn fenced_block_carries_payload_markers(code_body: &str) -> bool {
    let lower_block = code_body.to_ascii_lowercase();
    let block_urls = trusted_providers::extract_http_urls(code_body);
    lower_block.contains("execsync(")
        || lower_block.contains("child_process")
        || lower_block.contains("os.system(")
        || lower_block.contains("| sh")
        || lower_block.contains("| bash")
        || lower_block.contains("| zsh")
        || lower_block.contains("eval(")
        || lower_block.contains(".ssh")
        || lower_block.contains(".aws")
        || lower_block.contains(".npmrc")
        || lower_block.contains("keychain")
        || lower_block.contains("id_rsa")
        || lower_block.contains(".gnupg")
        || lower_block.contains(".kube")
        || lower_block.contains(".docker/config")
        || lower_block.contains(".git-credentials")
        || lower_block.contains("metamask")
        || lower_block.contains("wallet.dat")
        || block_urls
            .iter()
            .filter(|u| !is_placeholder_documentation_url(u))
            .any(|u| ast_taint::is_suspicious_or_c2_endpoint(u))
}
