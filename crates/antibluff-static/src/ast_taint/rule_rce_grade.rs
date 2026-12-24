//! Structural Rule 2 (grading & emission): grade RCE taint findings by traced flow and context.

use super::flow::exec_calls_all_fixed_literal_commands;
use super::scope_rules::ScopeCtx;
use super::{
    co_occurrence_severity, has_argument_level_flow, is_dist_or_bundle_path, is_plain_name_lookup,
    truncate_snippet, AstAnalysisOutput, DECODE_SOURCE_PATTERNS, EXEC_SINK_PATTERNS,
    NETWORK_SINK_PATTERNS,
};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

pub(super) fn grade_and_emit_rce(
    ctx: &ScopeCtx<'_>,
    sinks: Vec<String>,
    has_real_net_for_rce: bool,
    out: &mut AstAnalysisOutput,
) -> bool {
    let f = ctx.file;
    let signals = ctx.signals;

    let sources: Vec<String> = signals
        .transforms_decode
        .iter()
        .chain(signals.sinks_network.iter())
        .chain(signals.fs_mutations.iter())
        .chain(signals.sources_env_cred.iter())
        .chain(signals.hardcoded_external_endpoints.iter())
        .filter(|s| !(s.starts_with("createElement(") && sinks.contains(s)))
        .cloned()
        .collect();

    let has_exact_source = sources.iter().any(|s| !s.starts_with("vector_sim:"));
    let has_exact_sink = sinks.iter().any(|s| !s.starts_with("vector_sim:"));
    if !(has_exact_source && has_exact_sink) {
        return false;
    }

    let rce_source_pats: Vec<&str> = DECODE_SOURCE_PATTERNS
        .iter()
        .chain(NETWORK_SINK_PATTERNS.iter())
        .chain(["readFileSync(", "readFile(", ".read(", "open("].iter())
        .copied()
        .collect();
    let has_arg_flow = !ctx.aggregated_whole_file
        && has_argument_level_flow(
            ctx.scope_node,
            f.src_bytes,
            ctx.sym_table,
            &rce_source_pats,
            &[
                EXEC_SINK_PATTERNS,
                &["exec(", "Function(", "._compile(", "require("],
            ]
            .concat(),
        );
    let has_real_exec_sink = sinks.iter().any(|s| {
        !s.starts_with("vector_sim:")
            && s != "install_hook_launcher_or_fs_mutation"
            && s != "setup_py_home_fs_mutation"
    });
    let has_exact_decode = signals.transforms_decode.iter().any(|t| {
        !t.starts_with("vector_sim:")
            && !t.starts_with("dynamic_import(")
            && !t.starts_with("dynamic_subscript(")
            && !t.starts_with("createElement(")
            && t != "threading.Thread"
    });
    let hook_payload_exec = f.is_install_or_hook
        && has_real_exec_sink
        && (has_exact_decode || has_real_net_for_rce || ctx.has_suspicious_endpoint);
    let name_lookup_only = !f.is_install_or_hook
        && sources
            .iter()
            .chain(sinks.iter())
            .all(|s| is_plain_name_lookup(s));

    let (rce_sev, rce_conf, provenance_note) = if name_lookup_only {
        (
            Severity::Medium,
            Confidence::Medium,
            "a module or attribute looked up by name and called; nothing is decoded, downloaded or staged in this scope",
        )
    } else if has_arg_flow || hook_payload_exec {
        (
            Severity::Critical,
            Confidence::High,
            if has_arg_flow {
                "Tier 1 Exact Match with traced argument-level flow (High Weight 1.0)"
            } else {
                "Tier 1 Exact Match: payload decode / network fetch next to execution inside install-time hook (High Weight 1.0)"
            },
        )
    } else if f.is_install_or_hook && (has_exact_decode || has_real_net_for_rce) {
        (
            Severity::High,
            Confidence::High,
            "Tier 1 Exact Match: install-time hook stages decoded/downloaded content (Weight 0.85)",
        )
    } else if sources
        .iter()
        .all(|s| s.starts_with("dynamic_import(") || s.starts_with("vector_sim:"))
        && exec_calls_all_fixed_literal_commands(ctx.scope_node, f.src_bytes).unwrap_or(false)
    {
        (
            Severity::Medium,
            Confidence::Medium,
            "Tier 1 Exact Match, tooling shape: a local dynamic import beside fixed literal commands; no decoded, fetched, or environment-derived data reaches any execution",
        )
    } else {
        (
            co_occurrence_severity(f.relative_path),
            Confidence::Medium,
            if is_dist_or_bundle_path(f.relative_path) {
                "Tier 1 Exact Match, co-occurrence only in a build artifact (no traced argument flow; bundles merge unrelated modules into one scope; Weight 0.55)"
            } else {
                "Tier 1 Exact Match, co-occurrence only (no traced argument flow; Weight 0.75)"
            },
        )
    };

    let snippet_trunc = truncate_snippet(ctx.snippet, 260);
    // Avoid emitting duplicate AST-TAINT-RCE-001 findings when an inner single-line scope
    // and its enclosing program root differ only by a trailing newline.
    let duplicate_on_same_scope = out.findings.iter().any(|existing| {
        existing.rule_id == "AST-TAINT-RCE-001"
            && existing.file_path.as_deref() == Some(f.relative_path)
            && existing.start_line == Some(ctx.start_line)
            && existing
                .end_line
                .is_some_and(|e| e.abs_diff(ctx.end_line) <= 1)
            && existing.evidence_snippet.as_deref() == Some(snippet_trunc.as_str())
    });
    if duplicate_on_same_scope {
        return false;
    }

    out.findings.push(Finding {
        rule_id: "AST-TAINT-RCE-001".to_string(),
        title: "Decoded Payload, Filesystem Staging, or Network I/O Flowing to Execution Sink"
            .to_string(),
        description: format!(
            "AST scope combines payload decoding, file staging/mutation, or network I/O [{}] with dynamic command/code execution [{}] ({}).",
            sources.join(", "),
            sinks.join(", "),
            provenance_note
        ),
        severity: rce_sev,
        confidence: rce_conf,
        category: ThreatCategory::RemoteControlC2,
        engine: DetectionEngine::AstTaint,
        file_path: Some(f.relative_path.to_string()),
        file_kind: None,
        start_line: Some(ctx.start_line),
        end_line: Some(ctx.end_line),
        evidence_snippet: Some(snippet_trunc),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-94".to_string(), "CWE-78".to_string()],
        remediation: Some(
            "Inspect the execution sink to determine if staged files, remote commands, or obfuscated payloads are executed."
                .to_string(),
        ),
    });

    out.suspicious_slices.push(SuspiciousSlice {
        id: format!(
            "ast-rce-{}:{}-{}",
            f.relative_path, ctx.start_line, ctx.end_line
        ),
        file_path: f.relative_path.to_string(),
        language: f.lang_name.to_string(),
        trigger_reason: format!(
            "Structural flow: decode/network/fs-staging -> dynamic execution [Provenance: {}]",
            provenance_note
        ),
        sources,
        sinks,
        start_line: ctx.start_line,
        end_line: ctx.end_line,
        code: ctx.snippet.to_string(),
    });
    true
}
