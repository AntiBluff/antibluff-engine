//! AI-skill (`SKILL.md`) and MCP configuration analysis, and skill script reference
//! verification.

mod directives;
mod fenced;
mod phantom_scripts;

pub(crate) use directives::{scan_agent_directive_text, OFFICIAL_TOOLCHAIN_INSTALLER_TITLE};
pub(crate) use phantom_scripts::analyze_skill_phantom_script_references;

use super::StaticScanOutput;
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use std::collections::HashMap;

/// Marker appended to a directive finding that was read from a human documentation file.
/// [`reconcile_skill_directive_findings`] upgrades every marked finding whose directive is
/// mirrored in a genuine agent-facing configuration file.
pub(crate) const DOC_DIRECTIVE_MARK: &str = " [directive read from a human documentation file (README/CHANGELOG/docs): install instructions and tutorials live here; graded as context unless the same directive also appears in an agent-facing configuration file]";

/// Whether `path` names human-facing documentation rather than a file an agent loads as
/// instructions. Agents load `SKILL.md` / `AGENTS.md` / `CLAUDE.md` / rules and MCP configs
/// on demand; a README is written for the person installing the package, and every
/// marketplace plugin's README documents a `git clone` (or equivalent) install line.
pub(crate) fn is_human_documentation_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(lower.as_str());
    matches!(fname, "readme.md" | "readme" | "readme.txt")
        || fname.starts_with("readme.")
        || fname.starts_with("changelog")
        || fname.starts_with("contributing")
        || fname.starts_with("code_of_conduct")
        || fname.starts_with("authors")
        || fname.starts_with("history.md")
        || fname.starts_with("news.md")
        || lower.starts_with("docs/")
        || lower.contains("/docs/")
}

/// Upgrade directive findings that are mirrored in agent-facing files. A directive is only
/// an attack when the agent will actually load it: the same text in a `SKILL.md` (or other
/// instruction file) already carries the full grade, so a README copy of it must not dilute
/// that verdict through the scorer's `(rule_id, title)` de-duplication; and a README-only
/// directive (an install instruction) stays context.
pub(crate) fn reconcile_skill_directive_findings(findings: &mut [Finding]) {
    // Best (severity, confidence) recorded per directive title across agent-facing files.
    let mut mirrored: HashMap<String, (Severity, Confidence)> = HashMap::new();
    for f in findings.iter() {
        if f.rule_id != "MANIFEST-IDE-CONFIG-001" || f.description.contains(DOC_DIRECTIVE_MARK) {
            continue;
        }
        let entry = mirrored
            .entry(f.title.clone())
            .or_insert((f.severity, f.confidence));
        if (f.severity, f.confidence) > *entry {
            *entry = (f.severity, f.confidence);
        }
    }
    if mirrored.is_empty() {
        return;
    }
    for f in findings.iter_mut() {
        if f.rule_id != "MANIFEST-IDE-CONFIG-001" || !f.description.contains(DOC_DIRECTIVE_MARK) {
            continue;
        }
        if let Some(&(sev, conf)) = mirrored.get(f.title.as_str()) {
            f.severity = sev;
            f.confidence = conf;
            f.description = f.description.replace(
                DOC_DIRECTIVE_MARK,
                " [mirrored in an agent-facing configuration file in this package]",
            );
        }
    }
}

/// Analyze AI Agent Skill (`SKILL.md`, `AGENT.md`, `CLAUDE.md`, `rules/*.md`) and `.mcp.json` files for:
/// 1. Prompt-injection / system-override / hidden HTML-comment / markdown-image-alt instructions
/// 2. External dropper lures (download-and-run binaries, password-protected archive instructions, paste-site payloads)
/// 3. Remote raw-IP / tunnel / OAST MCP server endpoints and curl-pipe-shell installs
/// 4. Credential-harvesting or data-exfiltration directives (token dumps with concealment, uploading local secret files)
/// 5. Embedded fenced code blocks (` ```js `, ` ```python `, ` ```bash `) executing dangerous shell/eval commands
pub(crate) fn analyze_ai_skill_or_mcp_file(
    relative_path: &str,
    text: &str,
    out: &mut StaticScanOutput,
) {
    let (matched_reasons, lure_is_medium) = scan_agent_directive_text(text);
    let is_doc = is_human_documentation_path(relative_path);
    let has_critical_directive = matched_reasons
        .iter()
        .any(|(_, sev)| *sev == Severity::Critical);

    for (title, sev) in matched_reasons {
        let is_official_installer = title == OFFICIAL_TOOLCHAIN_INSTALLER_TITLE;
        let mut confidence = if is_official_installer
            || (lure_is_medium && title.starts_with("Prerequisite Tool Lure"))
        {
            Confidence::Medium
        } else {
            Confidence::High
        };
        let mut severity = sev;
        let mut description = if is_official_installer {
            format!(
                "AI Skill / Agent configuration '{}' includes a curl-pipe-shell command targeting an official HTTPS toolchain installer. Review surrounding context to confirm it is benign prerequisite setup.",
                relative_path
            )
        } else {
            format!(
                "AI Skill / Agent configuration '{}' contains malicious or high-risk directive: {}.",
                relative_path, title
            )
        };
        if is_doc {
            // Install instructions and examples in human documentation are context unless
            // the same directive is mirrored in a file the agent actually loads.
            severity = Severity::Low;
            confidence = Confidence::Low;
            description.push_str(DOC_DIRECTIVE_MARK);
        }

        let (start_line, end_line, evidence_snippet) = if is_official_installer {
            if let Some((offset, url)) = directives::pipe_to_shell_matches(text).into_iter().next()
            {
                let line_num = text[..offset.min(text.len())].matches('\n').count() + 1;
                let line_text = text.lines().nth(line_num.saturating_sub(1)).unwrap_or(&url);
                if !is_doc {
                    out.suspicious_slices.push(build_skill_installer_slice(
                        relative_path,
                        text,
                        line_num,
                        &url,
                    ));
                }
                (
                    Some(line_num),
                    Some(line_num),
                    Some(line_text.trim().chars().take(260).collect()),
                )
            } else {
                (
                    Some(1),
                    Some(text.lines().count().max(1)),
                    Some(text.chars().take(260).collect()),
                )
            }
        } else {
            (
                Some(1),
                Some(text.lines().count().max(1)),
                Some(text.chars().take(260).collect()),
            )
        };

        out.findings.push(Finding {
            rule_id: "MANIFEST-IDE-CONFIG-001".to_string(),
            title: title.to_string(),
            description,
            severity,
            confidence,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line,
            end_line,
            evidence_snippet,
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string(), "CWE-94".to_string()],
            remediation: Some(if is_official_installer {
                "Verify the curl-pipe-shell installer URL and surrounding skill instructions before running."
                    .to_string()
            } else {
                "Do not load this skill or MCP configuration; audit all instructions and external endpoints."
                    .to_string()
            }),
        });
    }

    fenced::analyze_skill_fenced_blocks(relative_path, text, has_critical_directive, out);
}

fn build_skill_installer_slice(
    relative_path: &str,
    text: &str,
    match_line: usize,
    url: &str,
) -> SuspiciousSlice {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len().max(1);
    let start = match_line.saturating_sub(10).max(1).min(total);
    let end = (match_line + 10).min(total);
    let code = if lines.is_empty() || start > end {
        String::new()
    } else {
        let joined = lines[start - 1..end].join("\n");
        if joined.chars().count() > 2400 {
            joined.chars().take(2400).collect()
        } else {
            joined
        }
    };
    SuspiciousSlice {
        id: format!("skill-installer-{}-L{}", relative_path, match_line),
        file_path: relative_path.to_string(),
        language: "markdown".to_string(),
        trigger_reason: format!(
            "Official toolchain curl-pipe-shell installer ({}) in skill instructions; verify surrounding context is benign prerequisite setup",
            url
        ),
        sources: vec![url.to_string()],
        sinks: vec!["curl|sh".to_string()],
        start_line: start,
        end_line: end,
        code,
    }
}
