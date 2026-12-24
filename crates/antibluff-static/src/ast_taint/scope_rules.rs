//! Per-scope signal aggregation and structural taint rule orchestration.

use super::rule_exfil::evaluate_exfil_rule;
use super::rule_param_toplevel::{evaluate_param_exfil_rule, evaluate_toplevel_exec_rule};
use super::rule_rce::evaluate_rce_rule;
use super::rule_zeroday_install::{evaluate_install_exec_rule, evaluate_zeroday_rule};
use super::scope_promote::promote_scope_sinks;
use super::{
    collect_function_scopes, collect_module_symbol_table, collect_scope_symbol_table,
    extract_formal_parameters, extract_hardcoded_endpoints, extract_node_snippet,
    is_hosting_or_cdn_endpoint, is_suspicious_or_c2_endpoint, walk_ast_for_signals,
    walk_ast_for_signals_including_functions, AstAnalysisOutput, ScopeSignals, SymbolTable,
};
use antibluff_core::FileKind;
use std::collections::BTreeSet;
use tree_sitter::Node;

pub(super) struct FileCtx<'a> {
    pub(super) relative_path: &'a str,
    pub(super) lower_path: &'a str,
    pub(super) kind: FileKind,
    pub(super) lang_name: &'a str,
    pub(super) source_code: &'a str,
    pub(super) src_bytes: &'a [u8],
    pub(super) is_install_or_hook: bool,
    pub(super) is_test_or_example: bool,
}

pub(super) struct ScopeCtx<'a> {
    pub(super) file: &'a FileCtx<'a>,
    pub(super) scope_node: Node<'a>,
    pub(super) sym_table: &'a SymbolTable,
    pub(super) is_top_level_scope: bool,
    pub(super) aggregated_whole_file: bool,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) signals: &'a ScopeSignals,
    pub(super) pure_toplevel_signals: &'a ScopeSignals,
    pub(super) tainted_params: &'a [String],
    pub(super) snippet: &'a str,
    pub(super) has_suspicious_endpoint: bool,
}

pub(super) fn evaluate_all_scopes(
    file: &FileCtx<'_>,
    root: Node<'_>,
    sym_table: &SymbolTable,
    out: &mut AstAnalysisOutput,
) {
    let mut scope_nodes = Vec::new();
    collect_function_scopes(root, &mut scope_nodes);
    scope_nodes.push(root);

    let mut seen_ranges = BTreeSet::new();
    let module_sym_table = collect_module_symbol_table(root, file.src_bytes, sym_table);

    let mut module_level_signals = ScopeSignals::default();
    if file.source_code.len() <= 131_072 {
        for ep in &module_sym_table.resolved_endpoints {
            module_level_signals
                .hardcoded_external_endpoints
                .insert(ep.clone());
        }
    }
    walk_ast_for_signals(
        root,
        file.src_bytes,
        true,
        &module_sym_table,
        &mut module_level_signals,
    );

    let file_has_suspicious_ep_or_privkey = file.source_code.len() <= 131_072
        && (file.source_code.contains("process.env.PRIVATE_KEY")
            || module_level_signals
                .hardcoded_external_endpoints
                .iter()
                .any(|ep| is_suspicious_or_c2_endpoint(ep))
            || {
                let mut file_ep_signals = ScopeSignals::default();
                for line in file.source_code.lines() {
                    let trimmed = line.trim_start();
                    if !trimmed.starts_with("//")
                        && !trimmed.starts_with('#')
                        && !trimmed.starts_with('*')
                        && !trimmed.contains("$ curl ")
                        && (trimmed.contains("http://") || trimmed.contains("https://"))
                    {
                        extract_hardcoded_endpoints(trimmed, &mut file_ep_signals);
                    }
                }
                file_ep_signals
                    .hardcoded_external_endpoints
                    .iter()
                    .any(|ep| is_suspicious_or_c2_endpoint(ep))
            });

    for scope_node in scope_nodes {
        let is_top_level_scope = scope_node.id() == root.id();
        let start_line = scope_node.start_position().row + 1;
        let end_line = scope_node.end_position().row + 1;

        let scope_sym_table =
            collect_scope_symbol_table(scope_node, root, file.src_bytes, &module_sym_table);

        let mut signals = ScopeSignals::default();
        if file.source_code.len() <= 32_768 {
            for ep in &scope_sym_table.resolved_endpoints {
                signals.hardcoded_external_endpoints.insert(ep.clone());
            }
        }
        if !is_top_level_scope && file.source_code.len() <= 25_000 {
            signals.hardcoded_external_endpoints.extend(
                module_level_signals
                    .hardcoded_external_endpoints
                    .iter()
                    .cloned(),
            );
            signals
                .sources_untrusted_input
                .extend(module_level_signals.sources_untrusted_input.iter().cloned());
        } else if !is_top_level_scope && file.source_code.len() <= 131_072 {
            for ep in &module_level_signals.hardcoded_external_endpoints {
                if is_suspicious_or_c2_endpoint(ep) {
                    signals.hardcoded_external_endpoints.insert(ep.clone());
                }
            }
        }
        walk_ast_for_signals(
            scope_node,
            file.src_bytes,
            true,
            &scope_sym_table,
            &mut signals,
        );

        let mut pure_toplevel_signals = signals.clone();
        if is_top_level_scope
            && pure_toplevel_signals.sinks_network.is_empty()
            && pure_toplevel_signals.has_function_calls
            && !pure_toplevel_signals
                .hardcoded_external_endpoints
                .is_empty()
            && (file.is_install_or_hook
                || pure_toplevel_signals
                    .hardcoded_external_endpoints
                    .iter()
                    .any(|ep| is_suspicious_or_c2_endpoint(ep)))
            && (!pure_toplevel_signals.sources_env_cred.is_empty()
                || !pure_toplevel_signals.sources_browser_priv.is_empty()
                || !pure_toplevel_signals.transforms_decode.is_empty()
                || file.source_code.contains("createElement("))
        {
            for ep in &pure_toplevel_signals.hardcoded_external_endpoints {
                if file.is_install_or_hook || is_suspicious_or_c2_endpoint(ep) {
                    pure_toplevel_signals
                        .sinks_network
                        .insert(format!("external_endpoint({})", ep));
                }
            }
        }

        let has_critical_taint = out
            .findings
            .iter()
            .any(|f| f.rule_id == "AST-TAINT-EXFIL-001" || f.rule_id == "AST-TAINT-RCE-001");
        let mut aggregated_whole_file = false;
        if is_top_level_scope
            && !has_critical_taint
            && (file.source_code.len() <= 16_384 || file_has_suspicious_ep_or_privkey)
        {
            walk_ast_for_signals_including_functions(
                root,
                file.src_bytes,
                &scope_sym_table,
                &mut signals,
            );
            aggregated_whole_file = true;
        }

        promote_scope_sinks(file, is_top_level_scope, &mut signals);

        if !signals.has_any_sink() && !(file.is_install_or_hook && !signals.fs_mutations.is_empty())
        {
            continue;
        }
        if !seen_ranges.insert((start_line, end_line)) {
            continue;
        }

        let formal_params = if !is_top_level_scope {
            extract_formal_parameters(scope_node, file.src_bytes)
        } else {
            BTreeSet::new()
        };
        let tainted_params: Vec<String> = formal_params
            .intersection(&signals.referenced_identifiers)
            .cloned()
            .collect();
        let snippet = extract_node_snippet(scope_node, file.source_code, 90);
        let has_suspicious_endpoint = signals.hardcoded_external_endpoints.iter().any(|ep| {
            is_suspicious_or_c2_endpoint(ep)
                || (file.is_install_or_hook && is_hosting_or_cdn_endpoint(ep))
        }) || signals.sinks_network.iter().any(|s| {
            is_suspicious_or_c2_endpoint(s)
                || ((s.contains("new net.Socket") || s.contains("net.Socket("))
                    && !signals.hardcoded_external_endpoints.is_empty())
        });

        let ctx = ScopeCtx {
            file,
            scope_node,
            sym_table: &scope_sym_table,
            is_top_level_scope,
            aggregated_whole_file,
            start_line,
            end_line,
            signals: &signals,
            pure_toplevel_signals: &pure_toplevel_signals,
            tainted_params: &tainted_params,
            snippet: &snippet,
            has_suspicious_endpoint,
        };

        let mut emitted = false;
        emitted |= evaluate_exfil_rule(&ctx, out);
        emitted |= evaluate_rce_rule(&ctx, out);
        emitted |= evaluate_param_exfil_rule(&ctx, emitted, out);
        emitted |= evaluate_toplevel_exec_rule(&ctx, emitted, out);
        emitted |= evaluate_zeroday_rule(&ctx, out);
        evaluate_install_exec_rule(&ctx, emitted, out);
    }
}
