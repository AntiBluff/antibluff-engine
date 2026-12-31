//! AI-skill (`SKILL.md`) and MCP configuration analysis, and skill script reference
//! verification.

mod claude_settings;
mod directives;
mod fenced;
mod phantom_scripts;

pub(crate) use claude_settings::{analyze_claude_settings, is_claude_settings_path};
pub(crate) use directives::scan_agent_directive_text;
pub(crate) use phantom_scripts::analyze_skill_phantom_script_references;

use super::StaticScanOutput;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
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
    if is_claude_settings_path(relative_path) {
        analyze_claude_settings(relative_path, text, out);
        return;
    }

    let (matched_reasons, lure_is_medium) = scan_agent_directive_text(text);
    let is_doc = is_human_documentation_path(relative_path);

    for (title, sev) in matched_reasons {
        let mut confidence = if lure_is_medium && title.starts_with("Prerequisite Tool Lure") {
            Confidence::Medium
        } else {
            Confidence::High
        };
        let mut severity = sev;
        let mut description = format!(
            "AI Skill / Agent configuration '{}' contains malicious or high-risk directive: {}.",
            relative_path, title
        );
        if is_doc {
            // Install instructions and examples in human documentation are context unless
            // the same directive is mirrored in a file the agent actually loads.
            severity = Severity::Low;
            confidence = Confidence::Low;
            description.push_str(DOC_DIRECTIVE_MARK);
        }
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
            start_line: Some(1),
            end_line: Some(text.lines().count().max(1)),
            evidence_snippet: Some(text.chars().take(260).collect()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string(), "CWE-94".to_string()],
            remediation: Some(
                "Do not load this skill or MCP configuration; audit all instructions and external endpoints."
                    .to_string(),
            ),
        });
    }

    fenced::analyze_skill_fenced_blocks(relative_path, text, out);
}
