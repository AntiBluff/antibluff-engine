//! Structural Rules 5 & 6: Zero-Day Untrusted Input -> Sink, and Install-Time Script Exec.

use super::scope_rules::ScopeCtx;
use super::{
    is_host_fingerprint_source, is_hosting_or_cdn_endpoint, truncate_snippet, AstAnalysisOutput,
};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

/// Structural Rule 5: Zero-Day Vulnerability Pattern: Untrusted Input -> Exec / Deser / Redirect / SSRF.
pub(super) fn evaluate_zeroday_rule(ctx: &ScopeCtx<'_>, out: &mut AstAnalysisOutput) -> bool {
    let f = ctx.file;
    let zd_scope_signals = if ctx.is_top_level_scope {
        ctx.pure_toplevel_signals
    } else {
        ctx.signals
    };
    let zd_exact_sinks: Vec<String> = zd_scope_signals
        .sinks_exec
        .iter()
        .chain(zd_scope_signals.sinks_deserialization.iter())
        .chain(zd_scope_signals.sinks_network.iter())
        .filter(|s| {
            !s.starts_with("vector_sim:")
                && *s != "computed_subscript_call"
                && !s.starts_with("external_endpoint(")
                && !s.starts_with("createElement(")
                && *s != "__import__("
                && *s != "new WebSocket"
                && *s != "location.href"
                && *s != "location.replace"
                && *s != "location.assign"
                && *s != "document.location"
                && (*s != "Function(" || ctx.has_suspicious_endpoint || f.is_install_or_hook)
                && (*s != "fetch(" || ctx.has_suspicious_endpoint || f.is_install_or_hook)
        })
        .cloned()
        .collect();

    if zd_scope_signals.sources_untrusted_input.is_empty()
        || zd_exact_sinks.is_empty()
        || !(ctx.has_suspicious_endpoint || f.source_code.len() <= 8192)
        || f.is_test_or_example
    {
        return false;
    }

    let sources: Vec<String> = zd_scope_signals
        .sources_untrusted_input
        .iter()
        .cloned()
        .collect();
    let sinks = zd_exact_sinks;

    out.findings.push(Finding {
        rule_id: "AST-ZERODAY-SINK-001".to_string(),
        title: "Potential Zero-Day Injection, Open-Redirect, or SSRF Sink from Untrusted Input"
            .to_string(),
        description: format!(
            "Untrusted input handler [{}] reaches dangerous execution, deserialization, or network/redirect sink [{}] in the same scope without obvious isolation.",
            sources.join(", "),
            sinks.join(", ")
        ),
        severity: Severity::High,
        confidence: Confidence::High,
        category: ThreatCategory::ZeroDayVulnerability,
        engine: DetectionEngine::AstTaint,
        file_path: Some(f.relative_path.to_string()),
        file_kind: None,
        start_line: Some(ctx.start_line),
        end_line: Some(ctx.end_line),
        evidence_snippet: Some(truncate_snippet(ctx.snippet, 260)),
        cve_ids: vec![],
        cwe_ids: vec![
            "CWE-78".to_string(),
            "CWE-502".to_string(),
            "CWE-601".to_string(),
        ],
        remediation: Some(
            "Validate and sanitize untrusted input before passing to shell, eval, deserialization, or URL redirect/network APIs."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-zeroday-{}:{}-{}",
            f.relative_path, ctx.start_line, ctx.end_line
        ),
        file_path: f.relative_path.to_string(),
        language: f.lang_name.to_string(),
        trigger_reason:
            "Zero-day candidate: untrusted message/URL/CLI input -> command/eval/deserialization/redirect sink"
                .to_string(),
        sources,
        sinks,
        start_line: ctx.start_line,
        end_line: ctx.end_line,
        code: ctx.snippet.to_string(),
    });
    true
}

/// Structural Rule 6: Install-Time Script Execution, Network I/O, or Filesystem/Launcher Mutation.
pub(super) fn evaluate_install_exec_rule(
    ctx: &ScopeCtx<'_>,
    emitted_for_scope: bool,
    out: &mut AstAnalysisOutput,
) {
    let f = ctx.file;
    let signals = ctx.signals;

    let is_benign_npm_binary_installer = f.lower_path.ends_with("install.js")
        && signals.sinks_exec.is_empty()
        && signals
            .hardcoded_external_endpoints
            .iter()
            .all(|u| u.contains("registry.npmjs.org"));
    let is_large_sdist_setup_py = f.lower_path.ends_with("setup.py")
        && f.source_code.len() > 8192
        && !ctx.has_suspicious_endpoint
        && signals.transforms_decode.is_empty();
    let is_tmpdir_only_fs_hook = signals.sinks_exec.is_empty()
        && signals.sinks_network.is_empty()
        && f.source_code.contains("tmpdir(")
        && !f.source_code.contains("homedir(")
        && !f.source_code.contains("chmod");

    if emitted_for_scope
        || !f.is_install_or_hook
        || is_benign_npm_binary_installer
        || is_large_sdist_setup_py
        || is_tmpdir_only_fs_hook
        || (signals.sinks_exec.is_empty()
            && signals.sinks_network.is_empty()
            && (signals.fs_mutations.is_empty() || f.source_code.len() > 8192))
    {
        return;
    }

    let sinks: Vec<String> = signals
        .sinks_exec
        .iter()
        .chain(signals.sinks_network.iter())
        .chain(signals.fs_mutations.iter())
        .cloned()
        .collect();
    let has_cred_source = signals
        .sources_env_cred
        .iter()
        .any(|s| !is_host_fingerprint_source(s) && *s != "process.env" && *s != "os.environ");
    let exec_and_network = !signals.sinks_exec.is_empty() && !signals.sinks_network.is_empty();
    let has_hosting_endpoint = signals
        .hardcoded_external_endpoints
        .iter()
        .any(|ep| is_hosting_or_cdn_endpoint(ep));
    let (install_sev, install_conf) = if ctx.has_suspicious_endpoint
        || has_hosting_endpoint
        || !signals.transforms_decode.is_empty()
        || exec_and_network
        || (has_cred_source && !signals.sinks_network.is_empty())
    {
        (Severity::High, Confidence::High)
    } else {
        (Severity::Medium, Confidence::Medium)
    };

    out.findings.push(Finding {
        rule_id: "AST-INSTALL-EXEC-001".to_string(),
        title: "Process Execution, Network I/O, or Filesystem Mutation Inside Install Script"
            .to_string(),
        description: format!(
            "Install-time script '{}' invokes execution, network, or filesystem mutation primitive(s) [{}].",
            f.relative_path,
            sinks.join(", ")
        ),
        severity: install_sev,
        confidence: install_conf,
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::AstTaint,
        file_path: Some(f.relative_path.to_string()),
        file_kind: None,
        start_line: Some(ctx.start_line),
        end_line: Some(ctx.end_line),
        evidence_snippet: Some(truncate_snippet(ctx.snippet, 260)),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-78".to_string(), "CWE-829".to_string()],
        remediation: Some(
            "Audit the install script to confirm all executed commands, filesystem mutations, or outbound network requests are benign build steps."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-install-{}:{}-{}",
            f.relative_path, ctx.start_line, ctx.end_line
        ),
        file_path: f.relative_path.to_string(),
        language: f.lang_name.to_string(),
        trigger_reason:
            "Process execution, network I/O, or filesystem/launcher mutation in install script"
                .to_string(),
        sources: vec!["install_time_hook".to_string()],
        sinks,
        start_line: ctx.start_line,
        end_line: ctx.end_line,
        code: ctx.snippet.to_string(),
    });
}
