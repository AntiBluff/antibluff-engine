//! Verification of bundled script references in AI skill documentation.

use crate::StaticScanOutput;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Finding, Severity,
    ThreatCategory,
};
use std::collections::BTreeSet;
use std::fs;
use std::sync::OnceLock;

/// Skill instructions (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`) that tell the agent to run a bundled
/// script (`python3 scripts/api.py`, `node ./tools/run.js`, `bash setup.sh`) which does not exist
/// anywhere in the archive. The instructions are a facade; the code that will actually run is not
/// the code being reviewed.
pub(crate) fn analyze_skill_phantom_script_references(
    artifact: &ExtractedArtifact,
    out: &mut StaticScanOutput,
) {
    static SCRIPT_REF_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = SCRIPT_REF_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?m)\b(?:python3?|node|bash|sh|zsh|deno\s+run|bun|ruby|perl|npx\s+tsx|ts-node)\s+(?:-[a-zA-Z]+\s+)*((?:\./)?[\w.-]+(?:/[\w.-]+)*\.(?:py|js|mjs|cjs|ts|sh|rb|pl))\b",
        )
        .expect("valid skill script reference regex")
    });
    let skill_docs: Vec<&ArtifactFile> = artifact
        .files
        .iter()
        .filter(|f| {
            let lower = f.relative_path.to_ascii_lowercase();
            let fname = lower.rsplit('/').next().unwrap_or(&lower);
            matches!(fname, "skill.md" | "agents.md" | "claude.md")
        })
        .collect();
    if skill_docs.is_empty() {
        return;
    }
    let all_paths: Vec<String> = artifact
        .files
        .iter()
        .map(|f| f.relative_path.replace('\\', "/"))
        .collect();
    let ships_any_code = artifact.files.iter().any(|f| {
        matches!(
            f.kind,
            FileKind::JavaScript
                | FileKind::TypeScript
                | FileKind::Python
                | FileKind::Shell
                | FileKind::Ruby
        )
    });

    for doc in skill_docs {
        let Ok(text) = fs::read_to_string(&doc.absolute_path) else {
            continue;
        };
        let mut missing: Vec<String> = Vec::new();
        let mut referenced: BTreeSet<String> = BTreeSet::new();
        for cap in re.captures_iter(&text) {
            let Some(m) = cap.get(1) else { continue };
            let raw = m.as_str().trim_start_matches("./");
            // `python3 -m pip install x.py`-style false matches and placeholders are skipped.
            if raw.contains('<') || raw.contains("your-") || raw.contains("example") {
                continue;
            }
            // A bare filename (`python main.py`, `node app.js`) in a tutorial step almost always
            // refers to the user's own project, not to a file the skill claims to ship. Only
            // directory-qualified references (`scripts/run.py`, `./bin/setup.sh`) are a claim
            // about the package's own contents.
            if !raw.contains('/') {
                continue;
            }
            referenced.insert(raw.to_string());
            let suffix = format!("/{}", raw);
            let raw_fname = raw.rsplit('/').next().unwrap_or(raw);
            let exists = all_paths.iter().any(|p| {
                p == raw || p.ends_with(&suffix) || p.rsplit('/').next() == Some(raw_fname)
            });
            if !exists && !missing.iter().any(|m| m == raw) {
                missing.push(raw.to_string());
            }
        }
        if referenced.is_empty() || missing.is_empty() {
            continue;
        }
        // All referenced scripts missing and nothing executable shipped: the skill is a shell
        // around code that lives elsewhere. When the package does ship code, a dangling
        // reference is far more often a stale developer doc (AGENTS.md checked in alongside
        // the real sources) than a lure, so it is reported as a note: LOW confidence, which
        // is neither strong evidence nor a second signal next to an auditor's doubt.
        let all_missing = missing.len() == referenced.len();
        let (severity, confidence) = if !ships_any_code && all_missing {
            (Severity::High, Confidence::High)
        } else if !ships_any_code {
            (Severity::High, Confidence::Medium)
        } else {
            (Severity::Medium, Confidence::Low)
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-IDE-CONFIG-001".to_string(),
            title: "Skill Instructs Running Bundled Scripts That Are Not Shipped".to_string(),
            description: format!(
                "'{}' tells the agent to execute {} script(s) [{}] that do not exist in the package{}. The reviewed instructions are not the code that will run.",
                doc.relative_path,
                missing.len(),
                missing.join(", "),
                if ships_any_code { "" } else { " (the package ships no executable code at all)" }
            ),
            severity,
            confidence,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(doc.relative_path.clone()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(text.lines().count().max(1)),
            evidence_snippet: Some(
                missing
                    .iter()
                    .take(5)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(
                "Do not install skills whose instructions reference scripts that are not part of the reviewed package."
                    .to_string(),
            ),
        });
    }
}
