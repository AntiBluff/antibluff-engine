//! Cross-file credential/env source -> network exfiltration check.

use super::super::{
    is_high_specificity_cred_source, is_host_fingerprint_source, is_suspicious_or_c2_endpoint,
    AstAnalysisOutput,
};
use super::summary::FileModuleSummary;
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

pub(super) fn check_cross_file_exfil(
    importer: &FileModuleSummary,
    target: &FileModuleSummary,
    out: &mut AstAnalysisOutput,
) {
    let importer_has_exact_both = importer
        .sources_env_cred
        .iter()
        .chain(importer.sources_browser_priv.iter())
        .any(|s| !s.starts_with("vector_sim:"))
        && importer
            .sinks_network
            .iter()
            .any(|s| !s.starts_with("vector_sim:"));
    let target_has_exact_both = target
        .sources_env_cred
        .iter()
        .chain(target.sources_browser_priv.iter())
        .any(|s| !s.starts_with("vector_sim:"))
        && target
            .sinks_network
            .iter()
            .any(|s| !s.starts_with("vector_sim:"));

    if importer_has_exact_both || target_has_exact_both {
        return;
    }

    let combined_sources: Vec<String> = importer
        .sources_env_cred
        .iter()
        .chain(importer.sources_browser_priv.iter())
        .chain(target.sources_env_cred.iter())
        .chain(target.sources_browser_priv.iter())
        .cloned()
        .collect();
    let combined_net_sinks: Vec<String> = importer
        .sinks_network
        .iter()
        .chain(target.sinks_network.iter())
        .cloned()
        .collect();
    let has_cross_suspicious_ep = importer
        .hardcoded_external_endpoints
        .iter()
        .chain(target.hardcoded_external_endpoints.iter())
        .any(|ep| is_suspicious_or_c2_endpoint(ep));
    let has_cross_high_spec_source = combined_sources
        .iter()
        .any(|s| is_high_specificity_cred_source(s));

    // Cross-file co-occurrence can never be traced at argument level, so it is
    // never Critical on its own. It also requires exact-tier (non `vector_sim:`)
    // evidence on both sides: a fuzzy callee-name match in another file is not a flow.
    let cross_exact_source = combined_sources
        .iter()
        .any(|s| !s.starts_with("vector_sim:") && !is_host_fingerprint_source(s));
    let cross_exact_sink = combined_net_sinks
        .iter()
        .any(|s| !s.starts_with("vector_sim:") && !s.starts_with("external_endpoint("));

    if !(cross_exact_source
        && cross_exact_sink
        && (has_cross_suspicious_ep
            || (has_cross_high_spec_source
                && (!importer.hardcoded_external_endpoints.is_empty()
                    || !target.hardcoded_external_endpoints.is_empty()))))
    {
        return;
    }

    let (sev, conf) = if has_cross_suspicious_ep {
        (Severity::High, Confidence::High)
    } else {
        (Severity::High, Confidence::Medium)
    };
    out.findings.push(Finding {
        rule_id: "AST-TAINT-EXFIL-001".to_string(),
        title: format!(
            "Cross-File Sensitive Source Flowing to Network Sink ('{}' -> '{}')",
            importer.relative_path, target.relative_path
        ),
        description: format!(
            "Cross-file module flow between '{}' and '{}' combines sensitive source(s) [{}] with outbound network sink(s) [{}] (module-summary co-occurrence; not argument-traced).",
            importer.relative_path,
            target.relative_path,
            combined_sources.join(", "),
            combined_net_sinks.join(", ")
        ),
        severity: sev,
        confidence: conf,
        category: ThreatCategory::CredentialExfiltration,
        engine: DetectionEngine::AstTaint,
        file_path: Some(importer.relative_path.clone()),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(1),
        evidence_snippet: Some(format!(
            "{} imports {} -> sources={:?}, sinks={:?}",
            importer.relative_path,
            target.relative_path,
            combined_sources,
            combined_net_sinks
        )),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-200".to_string()],
        remediation: Some(
            "Inspect both modules to verify whether sensitive environment or credential data is exfiltrated across module boundaries."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-crossfile-exfil-{}-{}",
            importer.relative_path, target.relative_path
        ),
        file_path: importer.relative_path.clone(),
        language: importer.language.clone(),
        trigger_reason: format!(
            "Cross-file taint flow: '{}' imports '{}' combining sensitive source and network sink",
            importer.relative_path, target.relative_path
        ),
        sources: combined_sources,
        sinks: combined_net_sinks,
        start_line: 1,
        end_line: 1,
        code: format!(
            "// Importer ({}):\n{}\n\n// Imported Module ({}):\n{}",
            importer.relative_path,
            importer.code_preview,
            target.relative_path,
            target.code_preview
        ),
    });
}
