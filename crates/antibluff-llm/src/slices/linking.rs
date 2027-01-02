//! Slice ranking, benign vetoes, and finding-to-slice linkage.

use crate::LlmAuditOutcome;
use antibluff_core::{Confidence, DetectionEngine, Finding, SuspiciousSlice};

/// Whether a heuristic finding is linked to a slice: same file and overlapping (or unknown) line
/// range. Findings without a file path are never linked.
pub fn finding_linked_to_slice(f: &Finding, slice: &SuspiciousSlice) -> bool {
    let Some(fp) = f.file_path.as_deref() else {
        return false;
    };
    if !same_file(fp, &slice.file_path) {
        // A manifest lifecycle-hook finding lives on package.json, but the code it describes is
        // the hook script. When the auditor reviewed that script, it reviewed this hook.
        if f.rule_id.starts_with("MANIFEST-NPM-HOOK") && hook_finding_runs_slice_file(f, slice) {
            return true;
        }
        // Capability-only browser-extension manifest findings live on manifest.json, while
        // the call sites that exercise those permissions live in the extension's JS/TS files.
        return ext_manifest_finding_matches_api_slice(f, slice);
    }
    match (f.start_line, f.end_line) {
        (Some(s), Some(e)) => s <= slice.end_line && e >= slice.start_line,
        (Some(s), None) => s >= slice.start_line && s <= slice.end_line,
        _ => true,
    }
}

/// Whether a lifecycle-hook finding's command line names the file a slice was cut from
/// (`node scripts/postinstall.js` vs `package/scripts/postinstall.js`).
pub(crate) fn hook_finding_runs_slice_file(f: &Finding, slice: &SuspiciousSlice) -> bool {
    const CODE_EXT: [&str; 7] = [".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".rb"];
    let slice_path = slice.file_path.replace('\\', "/");
    let slice_path = slice_path.trim_start_matches("./").trim_start_matches('/');
    let text = format!(
        "{} {}",
        f.description,
        f.evidence_snippet.as_deref().unwrap_or("")
    );
    text.split(|c: char| {
        c.is_whitespace() || matches!(c, '`' | '"' | '\'' | '(' | ')' | ';' | '&' | '|')
    })
    .filter(|tok| CODE_EXT.iter().any(|ext| tok.ends_with(ext)))
    .map(|tok| tok.trim_start_matches("./").trim_start_matches('/'))
    .filter(|tok| tok.contains('/') || tok.len() > 3)
    .any(|tok| slice_path == tok || slice_path.ends_with(&format!("/{tok}")))
}

pub(crate) fn same_file(a: &str, b: &str) -> bool {
    let na = a.trim_start_matches("./").trim_start_matches('/');
    let nb = b.trim_start_matches("./").trim_start_matches('/');
    na == nb || na.ends_with(nb) || nb.ends_with(na)
}

fn ext_manifest_finding_matches_api_slice(f: &Finding, slice: &SuspiciousSlice) -> bool {
    if !slice.id.starts_with("ext-api-") {
        return false;
    }
    let (id_prefix, source_tag) = match f.rule_id.as_str() {
        "MANIFEST-EXT-COOKIES-001" => ("ext-api-cookies-", "manifest:cookies+<all_urls>"),
        "MANIFEST-EXT-NATIVE-001" => ("ext-api-native-", "manifest:nativeMessaging"),
        "MANIFEST-EXT-CLIPBOARD-001" => ("ext-api-clipboard-", "manifest:clipboardRead"),
        "MANIFEST-EXT-DEBUGGER-001" => ("ext-api-debugger-", "manifest:debugger"),
        "MANIFEST-EXT-MITB-001" => ("ext-api-mitb-", "manifest:network-interception"),
        _ => return false,
    };
    slice.id.starts_with(id_prefix) || slice.sources.iter().any(|s| s == source_tag)
}

/// Rank slices so the ones that drive the verdict are audited first: slices linked to the most
/// severe heuristic findings, then exact-tier (non `vector_sim:`) matches, then discovery order.
pub fn rank_slices_for_audit<'a>(
    slices: &'a [SuspiciousSlice],
    prior_findings: &[Finding],
    max_slices: usize,
) -> Vec<&'a SuspiciousSlice> {
    let mut ranked: Vec<(u8, u8, usize, &SuspiciousSlice)> = slices
        .iter()
        .enumerate()
        .map(|(idx, slice)| {
            let linked_sev = prior_findings
                .iter()
                .filter(|f| finding_linked_to_slice(f, slice))
                .map(|f| f.severity.weight() as u8)
                .max()
                .unwrap_or(0);
            let exact_tier = if slice
                .sources
                .iter()
                .chain(slice.sinks.iter())
                .any(|s| s.starts_with("vector_sim:"))
            {
                0
            } else {
                1
            };
            (linked_sev, exact_tier, idx, slice)
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    ranked
        .into_iter()
        .take(max_slices)
        .map(|(_, _, _, s)| s)
        .collect()
}

/// Apply the auditor's benign verdicts as a veto: heuristic findings linked to a slice judged
/// benign (with at least `min_confidence`) are downgraded to `Confidence::Low`, which excludes
/// them from the corroboration count in `compute_score_and_verdict`. Hard invariants, advisory
/// findings and the auditor's own findings are never downgraded.
pub fn apply_benign_vetoes(
    findings: &mut [Finding],
    slices: &[SuspiciousSlice],
    outcome: &LlmAuditOutcome,
    min_confidence: Confidence,
) -> usize {
    let benign_ids = outcome.benign_slice_ids(min_confidence);
    if benign_ids.is_empty() {
        return 0;
    }
    let benign_slices: Vec<&SuspiciousSlice> = slices
        .iter()
        .filter(|s| benign_ids.contains(&s.id.as_str()))
        .collect();
    let mut downgraded = 0;
    for f in findings.iter_mut() {
        if f.confidence == Confidence::Low
            || f.engine == DetectionEngine::LlmSemanticAuditor
            || f.engine == DetectionEngine::OsvCve
            || antibluff_core::is_hard_invariant(f)
        {
            continue;
        }
        if benign_slices.iter().any(|s| finding_linked_to_slice(f, s)) {
            f.confidence = Confidence::Low;
            f.description.push_str(
                "\n\n[LLM semantic auditor reviewed this code slice and judged it benign; confidence downgraded.]",
            );
            downgraded += 1;
        }
    }
    downgraded
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_core::{Severity, ThreatCategory};

    #[test]
    fn extension_manifest_findings_link_to_matching_api_slices() {
        let cookies_finding = Finding {
            rule_id: "MANIFEST-EXT-COOKIES-001".into(),
            title: "Cookies".into(),
            description: String::new(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some("manifest.json".into()),
            file_kind: None,
            start_line: Some(5),
            end_line: Some(5),
            evidence_snippet: None,
            cve_ids: vec![],
            cwe_ids: vec![],
            remediation: None,
        };
        let cookies_slice = SuspiciousSlice {
            id: "ext-api-cookies-0-12".into(),
            file_path: "background.js".into(),
            language: "javascript".into(),
            trigger_reason: String::new(),
            sources: vec![],
            sinks: vec![],
            start_line: 1,
            end_line: 25,
            code: String::new(),
        };
        let native_slice = SuspiciousSlice {
            id: "ext-api-native-1-4".into(),
            file_path: "bridge.js".into(),
            language: "javascript".into(),
            trigger_reason: String::new(),
            sources: vec![],
            sinks: vec![],
            start_line: 1,
            end_line: 20,
            code: String::new(),
        };
        assert!(finding_linked_to_slice(&cookies_finding, &cookies_slice));
        assert!(!finding_linked_to_slice(&cookies_finding, &native_slice));
    }
}
