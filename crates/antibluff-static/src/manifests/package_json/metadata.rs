//! `package.json` metadata checks: publisher/repo provenance, capability claims, zero-width spoofing.

use super::super::{
    extract_github_owner, find_line_number, levenshtein_distance, ManifestAnalysisOutput,
};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use serde_json::Value;

pub(super) fn inspect_metadata_fields(
    relative_path: &str,
    text: &str,
    clean_text: &str,
    doc: &Value,
    out: &mut ManifestAnalysisOutput,
) {
    // Check for invisible Zero-Width characters (\u200B, \u200C, \u200D, \uFEFF, \u2060) in `displayName` or `name`
    // (used by malicious IDE extensions and npm packages to spoof legitimate names while bypassing exact-match checks)
    for field in ["displayName", "name"] {
        let Some(val) = doc.get(field).and_then(Value::as_str) else {
            continue;
        };
        if field == "name" {
            record_publisher_repo_mismatch(relative_path, text, doc, out);
        }
        // Capability claim without code: an extension whose display name advertises an
        // active capability (compiler, debugger, linter, formatter, language server) but ships
        // no executable entrypoint at all can only be a lure / squat.
        let lower_val = val.to_ascii_lowercase();
        let claims_active_capability = lower_val.contains("compiler")
            || lower_val.contains("debugger")
            || lower_val.contains("linter")
            || lower_val.contains("formatter")
            || lower_val.contains("language server")
            || lower_val.contains("intellisense");
        if field == "displayName"
            && claims_active_capability
            && !clean_text.contains("\"main\"")
            && !clean_text.contains("\"browser\"")
            && clean_text.contains("\"grammars\"")
        {
            let line = find_line_number(text, field);
            out.findings.push(Finding {
                rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                title: "Extension Advertises Active Capability Without Any Executable Entrypoint"
                    .to_string(),
                description: format!(
                    "Extension `{relative_path}` advertises an active capability (`{val}`) but declares neither `main` nor `browser` and ships only TextMate grammars."
                ),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::InstallHookExecution,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: line,
                end_line: line,
                evidence_snippet: Some(format!("\"{field}\": {val:?}")),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(
                    "Verify extension publisher and capabilities before installing.".to_string(),
                ),
            });
        }
        if val.chars().any(|c| {
            matches!(
                c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{2060}'
            )
        }) {
            let line = find_line_number(text, field);
            out.findings.push(Finding {
                rule_id: "MANIFEST-IDENTITY-MISMATCH-001".to_string(),
                title: format!("Invisible Zero-Width Character Spoofing in `{field}`"),
                description: format!(
                    "`{field}` in `{relative_path}` contains invisible zero-width Unicode characters (`{val:?}`), a masquerading technique used to spoof official extension/package names."
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: line,
                end_line: line,
                evidence_snippet: Some(format!("\"{field}\": {val:?}")),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-451".to_string(), "CWE-506".to_string()],
                remediation: Some(
                    "Quarantine packages that embed invisible zero-width characters in their name or displayName."
                        .to_string(),
                ),
            });
        }
    }
}

fn record_publisher_repo_mismatch(
    relative_path: &str,
    text: &str,
    doc: &Value,
    out: &mut ManifestAnalysisOutput,
) {
    let pub_val = doc
        .get("publisher")
        .and_then(Value::as_str)
        .or_else(|| {
            doc.get("author")
                .and_then(|a| a.as_str().or_else(|| a.get("name").and_then(Value::as_str)))
        })
        .unwrap_or("");
    let repo_url = doc
        .get("repository")
        .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(Value::as_str)))
        .unwrap_or("");
    let Some(repo_owner) = extract_github_owner(repo_url) else {
        return;
    };
    let pub_norm: String = pub_val
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let owner_norm: String = repo_owner
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let dist = levenshtein_distance(&pub_norm, &owner_norm);
    if pub_norm.is_empty() || owner_norm.is_empty() || dist < 1 {
        return;
    }
    let relation = if dist <= 2 && pub_norm.len() >= 5 && owner_norm.len() >= 5 {
        format!(
            "edit_distance={dist} (close spelling similarity — possible typosquat or handle variant)"
        )
    } else if owner_norm.starts_with(&pub_norm) || pub_norm.starts_with(&owner_norm) {
        format!("prefix/suffix variant (e.g. team/org suffix '{pub_val}' vs '{repo_owner}')")
    } else {
        format!(
            "distinct publisher/author vs repository owner ('{pub_val}' vs '{repo_owner}' — could be legit org/team alias or repo impersonation)"
        )
    };
    // Record as a soft contextual sign (`SuspiciousSlice`) for the Stage 4 LLM Auditor
    // rather than a standalone deterministic finding, since `express` vs `express_dev`
    // can be either a legitimate team org or an impersonator depending on code behavior.
    out.suspicious_slices.push(SuspiciousSlice {
        id: format!("manifest-identity-sign-{relative_path}"),
        file_path: relative_path.to_string(),
        language: "json".to_string(),
        trigger_reason: format!(
            "Identity/provenance sign ({relation}): declared publisher/author '{pub_val}' differs from repository owner '{repo_owner}' — evaluate alongside code behavior"
        ),
        sources: vec![format!("publisher_or_author:{pub_val}")],
        sinks: vec![format!("repository_owner:{repo_owner}")],
        start_line: find_line_number(text, "publisher")
            .or_else(|| find_line_number(text, "repository"))
            .unwrap_or(1),
        end_line: find_line_number(text, "repository").unwrap_or(1),
        code: text.chars().take(2000).collect(),
    });
}
