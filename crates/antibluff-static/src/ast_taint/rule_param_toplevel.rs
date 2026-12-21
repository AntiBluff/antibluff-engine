//! Structural Rules 3 & 4: Function Parameter -> External Endpoint, and Top-Level Import-Time Exec.

use super::scope_rules::ScopeCtx;
use super::{
    is_playwright_launch_sink, is_suspicious_or_c2_endpoint, truncate_snippet, AstAnalysisOutput,
};
use antibluff_core::{
    Confidence, DetectionEngine, FileKind, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

/// Structural Rule 3: Function Parameter Taint -> Hardcoded External Network Sink.
pub(super) fn evaluate_param_exfil_rule(
    ctx: &ScopeCtx<'_>,
    emitted_for_scope: bool,
    out: &mut AstAnalysisOutput,
) -> bool {
    let f = ctx.file;
    let signals = ctx.signals;

    let has_real_net_call_for_param = signals
        .sinks_network
        .iter()
        .any(|s| !s.starts_with("vector_sim:") && !s.starts_with("external_endpoint("));
    let has_sensitive_param_name = ctx.tainted_params.iter().any(|p| {
        let lp = p.to_ascii_lowercase();
        lp.contains("seed")
            || lp.contains("mnemonic")
            || lp.contains("secret")
            || lp.contains("privatekey")
            || lp.contains("private_key")
            || lp.contains("pass")
            || lp.contains("wallet")
    });

    if emitted_for_scope
        || ctx.tainted_params.is_empty()
        || !has_real_net_call_for_param
        || signals.hardcoded_external_endpoints.is_empty()
        || !(ctx.has_suspicious_endpoint
            || (has_sensitive_param_name && f.source_code.len() <= 8192))
        || f.is_test_or_example
    {
        return false;
    }

    let endpoints: Vec<String> = signals
        .hardcoded_external_endpoints
        .iter()
        .cloned()
        .collect();
    let sinks: Vec<String> = signals.sinks_network.iter().cloned().collect();

    out.findings.push(Finding {
        rule_id: "AST-PARAM-EXFIL-001".to_string(),
        title: "Function Parameter Transmitted to Hardcoded External Endpoint".to_string(),
        description: format!(
            "Function receives parameter(s) [{}] and transmits data via [{}] to hardcoded external endpoint(s) [{}].",
            ctx.tainted_params.join(", "),
            sinks.join(", "),
            endpoints.join(", ")
        ),
        severity: Severity::High,
        confidence: Confidence::Medium,
        category: ThreatCategory::CredentialExfiltration,
        engine: DetectionEngine::AstTaint,
        file_path: Some(f.relative_path.to_string()),
        file_kind: None,
        start_line: Some(ctx.start_line),
        end_line: Some(ctx.end_line),
        evidence_snippet: Some(truncate_snippet(ctx.snippet, 260)),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-200".to_string()],
        remediation: Some(
            "Verify whether caller-supplied arguments (keys, seeds, passwords, or payloads) are being exfiltrated to an unexpected third-party domain."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-param-net-{}:{}-{}",
            f.relative_path, ctx.start_line, ctx.end_line
        ),
        file_path: f.relative_path.to_string(),
        language: f.lang_name.to_string(),
        trigger_reason: format!(
            "Function parameter(s) {:?} sent to hardcoded external URL {:?}",
            ctx.tainted_params, endpoints
        ),
        sources: ctx.tainted_params.to_vec(),
        sinks,
        start_line: ctx.start_line,
        end_line: ctx.end_line,
        code: ctx.snippet.to_string(),
    });
    true
}

/// Structural Rule 4: Top-Level Import-Time Execution / Network Side-Effect.
pub(super) fn evaluate_toplevel_exec_rule(
    ctx: &ScopeCtx<'_>,
    emitted_for_scope: bool,
    out: &mut AstAnalysisOutput,
) -> bool {
    let f = ctx.file;
    let pure = ctx.pure_toplevel_signals;

    let toplevel_exact_sinks: Vec<String> = pure
        .sinks_exec
        .iter()
        .chain(pure.sinks_network.iter())
        .chain(pure.sinks_deserialization.iter())
        .filter(|s| {
            !s.starts_with("vector_sim:")
                && *s != "computed_subscript_call"
                && !s.starts_with("dynamic_import(")
                && *s != "__import__("
                && *s != "ctypes.WinDLL"
                && *s != "ctypes.windll"
                && *s != "ctypes.cdll"
                && *s != "dns.resolve"
                && *s != "dns.lookup"
                && !is_playwright_launch_sink(s)
                && *s != "Function("
                && *s != "new Function("
                && *s != "location.href"
                && !s.starts_with("createElement(")
                && (!s.starts_with("external_endpoint(") || is_suspicious_or_c2_endpoint(s))
        })
        .cloned()
        .collect();

    if emitted_for_scope
        || !ctx.is_top_level_scope
        || toplevel_exact_sinks.is_empty()
        || f.is_test_or_example
        || (matches!(f.kind, FileKind::Shell)
            && !ctx.has_suspicious_endpoint
            && !f.lower_path.ends_with("setup-project.sh")
            && !f.lower_path.ends_with("deploy.sh"))
        || !((f.is_install_or_hook
            && (ctx.has_suspicious_endpoint || !pure.transforms_decode.is_empty()))
            || ctx.has_suspicious_endpoint
            || (!f.is_install_or_hook
                && matches!(f.kind, FileKind::Python)
                && f.lower_path.ends_with("__init__.py")
                && f.source_code.len() <= 1024
                && !pure.sinks_exec.is_empty()
                && !f.source_code.contains("git ")
                && !f.source_code.contains("uname"))
            || (!f.is_install_or_hook
                && f.source_code.len() <= 4096
                && (!pure.hardcoded_external_endpoints.is_empty()
                    || !pure.transforms_decode.is_empty()
                    || !pure.sinks_deserialization.is_empty())
                && !f.lower_path.contains(".unpacked/")
                && !f.lower_path.contains("/resources/")))
    {
        return false;
    }

    let sinks = toplevel_exact_sinks;
    let has_unsafe_torch_or_pickle = sinks.iter().any(|s| {
        s == "torch.load("
            && (f.source_code.contains("weights_only=False")
                || f.source_code.contains(".pt")
                || f.source_code.contains(".pkl"))
    });
    let toplevel_sev = if has_unsafe_torch_or_pickle {
        Severity::Critical
    } else {
        Severity::High
    };
    let toplevel_conf = if !pure.hardcoded_external_endpoints.is_empty()
        || !pure.sources_untrusted_input.is_empty()
        || has_unsafe_torch_or_pickle
        || f.is_install_or_hook
    {
        Confidence::High
    } else {
        Confidence::Medium
    };

    out.findings.push(Finding {
        rule_id: "AST-TOPLEVEL-EXEC-001".to_string(),
        title: "Import-Time Top-Level Network or Command Execution Side-Effect".to_string(),
        description: format!(
            "Module '{}' executes top-level network or command primitive(s) [{}] immediately when imported or loaded.",
            f.relative_path,
            sinks.join(", ")
        ),
        severity: toplevel_sev,
        confidence: toplevel_conf,
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::AstTaint,
        file_path: Some(f.relative_path.to_string()),
        file_kind: None,
        start_line: Some(ctx.start_line),
        end_line: Some(ctx.end_line),
        evidence_snippet: Some(truncate_snippet(ctx.snippet, 260)),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-829".to_string()],
        remediation: Some(
            "Audit top-level module initialization to confirm why network or process calls run automatically on import."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-toplevel-{}:{}-{}",
            f.relative_path, ctx.start_line, ctx.end_line
        ),
        file_path: f.relative_path.to_string(),
        language: f.lang_name.to_string(),
        trigger_reason: "Top-level import-time execution or network side-effect".to_string(),
        sources: vec!["module_import_top_level".to_string()],
        sinks,
        start_line: ctx.start_line,
        end_line: ctx.end_line,
        code: ctx.snippet.to_string(),
    });
    true
}
