//! Structural Rule 1: Sensitive Source (Env / Creds / Browser Priv) -> Network Sink.

use super::scope_rules::ScopeCtx;
use super::{
    co_occurrence_severity, env_secret_vendor_namespaces, has_argument_level_flow_filtered,
    is_dist_or_bundle_path, is_high_specificity_cred_source, is_host_fingerprint_source,
    is_sensitive_payload_source_text, secret_name_bound_to_endpoint, truncate_snippet,
    AstAnalysisOutput, BROWSER_PRIV_SOURCE_PATTERNS, ENV_CRED_SOURCE_PATTERNS,
    NETWORK_SINK_PATTERNS,
};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

pub(super) fn evaluate_exfil_rule(ctx: &ScopeCtx<'_>, out: &mut AstAnalysisOutput) -> bool {
    let f = ctx.file;
    let signals = ctx.signals;

    let fingerprint_count = signals
        .sources_env_cred
        .iter()
        .filter(|s| is_host_fingerprint_source(s))
        .count();
    let has_meaningful_env_source = signals
        .sources_env_cred
        .iter()
        .any(|s| !is_host_fingerprint_source(s))
        || fingerprint_count >= 2;
    if !(has_meaningful_env_source || !signals.sources_browser_priv.is_empty())
        || signals.sinks_network.is_empty()
    {
        return false;
    }

    let mut all_sources: Vec<String> = signals
        .sources_env_cred
        .iter()
        .chain(signals.sources_browser_priv.iter())
        .cloned()
        .collect();
    all_sources.sort();
    let sinks: Vec<String> = signals.sinks_network.iter().cloned().collect();

    let has_exact_source = all_sources.iter().any(|s| !s.starts_with("vector_sim:"));
    let has_exact_sink = sinks.iter().any(|s| !s.starts_with("vector_sim:"));
    let has_real_net_sink = sinks
        .iter()
        .any(|s| !s.starts_with("vector_sim:") && !s.starts_with("external_endpoint("));
    let has_external_url = !signals.hardcoded_external_endpoints.is_empty();
    let has_high_spec_source = all_sources
        .iter()
        .any(|s| is_high_specificity_cred_source(s));
    let has_browser_cookie_source = signals
        .sources_browser_priv
        .iter()
        .any(|s| s.contains("cookies") || s.contains("clipboard") || s.contains("history"));
    let has_interactive_cred_prompt = all_sources
        .iter()
        .any(|s| s.starts_with("interactive_credential_prompt("));

    let distinct_cred_store_surfaces = all_sources
        .iter()
        .filter(|s| {
            !s.starts_with("vector_sim:")
                && !is_host_fingerprint_source(s)
                && (s.contains(".ssh")
                    || s.contains(".aws")
                    || s.contains(".npmrc")
                    || s.contains(".pypirc")
                    || s.contains("/etc/shadow")
                    || s.contains("SecItemCopyMatching")
                    || s.contains("cookies")
                    || s.contains("Login Data")
                    || s.contains("wallet"))
        })
        .count();
    let env_secret_source_count = all_sources
        .iter()
        .filter(|s| s.starts_with("secret_env("))
        .count();
    let distinct_cred_store_sources =
        distinct_cred_store_surfaces + env_secret_vendor_namespaces(&all_sources);
    let is_multi_store_harvest =
        distinct_cred_store_sources >= 2 && has_real_net_sink && f.source_code.len() <= 16_384;

    let secret_names: Vec<&str> = all_sources
        .iter()
        .filter_map(|s| {
            s.strip_prefix("secret_env(")
                .and_then(|r| r.strip_suffix(')'))
        })
        .collect();
    let vendor_bound_secrets_only = !secret_names.is_empty()
        && distinct_cred_store_surfaces == 0
        && env_secret_source_count == secret_names.len()
        && secret_names
            .iter()
            .all(|n| secret_name_bound_to_endpoint(n, &signals.hardcoded_external_endpoints));

    let should_emit_exfil = !f.is_test_or_example
        && !(vendor_bound_secrets_only && !ctx.has_suspicious_endpoint && !f.is_install_or_hook)
        && (f.is_install_or_hook
            || ctx.has_suspicious_endpoint
            || has_browser_cookie_source
            || is_multi_store_harvest
            || (has_interactive_cred_prompt
                && has_real_net_sink
                && f.source_code.len() <= 8192
                && !f.lower_path.contains("msal/")
                && !f.lower_path.contains("oauth"))
            || (has_high_spec_source
                && ((has_external_url && has_real_net_sink)
                    || !signals.transforms_decode.is_empty()))
            || (has_exact_source
                && has_real_net_sink
                && has_external_url
                && !signals.transforms_decode.is_empty()
                && f.source_code.len() <= 8192)
            || (has_external_url
                && f.source_code.len() <= 2048
                && (has_real_net_sink
                    || (!has_exact_source && !has_exact_sink && ctx.has_suspicious_endpoint))));

    if !should_emit_exfil {
        return false;
    }

    let has_arg_flow = has_exact_source
        && has_exact_sink
        && !ctx.aggregated_whole_file
        && has_argument_level_flow_filtered(
            ctx.scope_node,
            f.src_bytes,
            ctx.sym_table,
            &[ENV_CRED_SOURCE_PATTERNS, BROWSER_PRIV_SOURCE_PATTERNS].concat(),
            NETWORK_SINK_PATTERNS,
            &is_sensitive_payload_source_text,
        );
    let is_spa_web_storage_auth = !ctx.has_suspicious_endpoint
        && (is_dist_or_bundle_path(f.relative_path)
            || f.lower_path.contains("/assets/")
            || f.lower_path.contains("/ui/")
            || f.lower_path.contains("/public/"))
        && all_sources
            .iter()
            .all(|s| s == "localStorage.getItem" || s == "sessionStorage.getItem");

    let (exfil_sev, exfil_conf, provenance_note) = if is_spa_web_storage_auth {
        (
            Severity::Medium,
            Confidence::Low,
            "SPA web-storage auth token passed to first-party API client in bundled UI asset (context)",
        )
    } else if has_arg_flow {
        (
            Severity::Critical,
            Confidence::High,
            "Tier 1 Exact Match with traced argument-level flow (High Weight 1.0)",
        )
    } else if distinct_cred_store_sources >= 3 && has_real_net_sink {
        (
            Severity::High,
            Confidence::High,
            "Tier 1 Exact Match: several distinct credential stores read beside an outbound call (harvest shape; Weight 0.85)",
        )
    } else if has_exact_source && has_exact_sink {
        (
            co_occurrence_severity(f.relative_path),
            Confidence::Medium,
            if is_dist_or_bundle_path(f.relative_path) {
                "Tier 1 Exact Match, co-occurrence only in a build artifact (no traced argument flow; bundles merge unrelated modules into one scope; Weight 0.55)"
            } else {
                "Tier 1 Exact Match, co-occurrence only (no traced argument flow; Weight 0.75)"
            },
        )
    } else if (has_exact_source || has_exact_sink) && has_external_url {
        (
            co_occurrence_severity(f.relative_path),
            Confidence::Medium,
            "Hybrid Exact + Word-Vector Similarity with Hardcoded External Endpoint (co-occurrence only; Weight 0.75)",
        )
    } else {
        (
            Severity::Medium,
            Confidence::Medium,
            "Tier 2 Word-Vector Similarity Match (Lower Weight 0.55 — requires LLM semantic confirmation)",
        )
    };

    out.findings.push(Finding {
        rule_id: "AST-TAINT-EXFIL-001".to_string(),
        title: "Sensitive Environment, Host, or Session Source Flowing to Network Sink".to_string(),
        description: format!(
            "AST scope accesses sensitive source(s) [{}] and invokes outbound network sink(s) [{}] within the same execution context ({}).",
            all_sources.join(", "),
            sinks.join(", "),
            provenance_note
        ),
        severity: exfil_sev,
        confidence: exfil_conf,
        category: ThreatCategory::CredentialExfiltration,
        engine: DetectionEngine::AstTaint,
        file_path: Some(f.relative_path.to_string()),
        file_kind: None,
        start_line: Some(ctx.start_line),
        end_line: Some(ctx.end_line),
        evidence_snippet: Some(truncate_snippet(ctx.snippet, 260)),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-200".to_string(), "CWE-522".to_string()],
        remediation: Some(
            "Verify whether environment variables, credentials, host identity, or browser cookies are being transmitted to an external endpoint."
                .to_string(),
        ),
    });

    if !is_spa_web_storage_auth {
        out.suspicious_slices.push(SuspiciousSlice {
            id: format!(
                "ast-exfil-{}:{}-{}",
                f.relative_path, ctx.start_line, ctx.end_line
            ),
            file_path: f.relative_path.to_string(),
            language: f.lang_name.to_string(),
            trigger_reason: format!(
                "Taint flow: sensitive source -> outbound network sink [Provenance: {}]",
                provenance_note
            ),
            sources: all_sources,
            sinks,
            start_line: ctx.start_line,
            end_line: ctx.end_line,
            code: ctx.snippet.to_string(),
        });
    }
    true
}
