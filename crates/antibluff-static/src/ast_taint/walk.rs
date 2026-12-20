//! AST walkers, structural inspection, and the expression classifier (incl. word vectors).

mod classify;
mod concept_match;
mod structure;
mod word_vectors;

use super::{
    call_is_diagnostic, extract_hardcoded_endpoints, normalize_aliased_expression,
    string_in_diagnostic_context, ScopeSignals, SymbolTable,
};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use tree_sitter::Node;

pub(super) use classify::classify_ast_expression;
use structure::inspect_ast_structure;

/// Collapse whitespace around member access so a Prettier-style chained call split over
/// lines (`https\n  .get(url, cb)`, `axios\n  .post(...)`) or a Python parenthesised
/// continuation (`(requests\n  .get(...))`) matches the same `https.get` / `requests.get`
/// sink patterns as its single-line form. Only `.` preceded by an identifier character,
/// `)` or `]` and followed by an identifier start is touched, so numeric literals, spread
/// operators (`...args`), and string contents with a lone ` . ` are left as they are.
pub(super) fn collapse_member_access_whitespace(text: &str) -> String {
    if !text.contains(" .") && !text.contains(". ") && !text.contains("\t.") {
        return text.to_string();
    }
    static MEMBER_WS_RE: OnceLock<Regex> = OnceLock::new();
    let re = MEMBER_WS_RE.get_or_init(|| {
        Regex::new(r"([A-Za-z0-9_$\)\]])\s*\.\s*([A-Za-z_$])").expect("valid member ws regex")
    });
    // Two passes so `a\n  .b\n  .c` (a three-link chain) collapses fully even when the
    // first match consumes the identifier that the second match needs as its left anchor.
    let once = re.replace_all(text, "$1.$2");
    re.replace_all(&once, "$1.$2").into_owned()
}

pub(super) fn collect_function_scopes<'a>(node: Node<'a>, out: &mut Vec<Node<'a>>) {
    let kind = node.kind();
    if matches!(
        kind,
        "function_declaration"
            | "method_definition"
            | "function_definition"
            | "method"
            | "arrow_function"
            | "function_expression"
            | "function"
            | "generator_function"
            | "generator_function_declaration"
    ) {
        out.push(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_function_scopes(child, out);
    }
}

/// Extract formal parameter identifiers from a function or method AST node.
pub(super) fn extract_formal_parameters(func_node: Node<'_>, src: &[u8]) -> BTreeSet<String> {
    let mut params = BTreeSet::new();
    let mut cursor = func_node.walk();
    for child in func_node.children(&mut cursor) {
        let ck = child.kind();
        if ck.contains("parameter") || ck == "parameters" || ck == "formal_parameters" {
            collect_identifiers_recursive(child, src, &mut params);
        }
    }
    for ignored in [
        "self", "cls", "this", "options", "opts", "kwargs", "args", "resolve", "reject", "next",
        "done", "cb", "callback", "err", "error", "req", "res",
    ] {
        params.remove(ignored);
    }
    params
}

pub(super) fn collect_identifiers_recursive(
    node: Node<'_>,
    src: &[u8],
    out: &mut BTreeSet<String>,
) {
    if node.kind() == "identifier" {
        if let Ok(name) = node.utf8_text(src) {
            let trimmed = name.trim();
            if trimmed.len() >= 2 && trimmed.len() <= 64 {
                out.insert(trimmed.to_string());
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_identifiers_recursive(child, src, out);
    }
}

fn inspect_node_expressions(
    node: Node<'_>,
    kind: &str,
    src: &[u8],
    sym_table: &SymbolTable,
    signals: &mut ScopeSignals,
) {
    let is_docstring_stmt = kind.contains("string")
        && node
            .parent()
            .is_some_and(|p| p.kind() == "expression_statement");
    if !is_docstring_stmt
        && (kind.contains("string") || kind == "binary_expression" || kind == "binary_operator")
    {
        if let Ok(lit) = node.utf8_text(src) {
            if lit.len() <= 1024 && !string_in_diagnostic_context(node, src) {
                let folded = normalize_aliased_expression(lit, sym_table);
                extract_hardcoded_endpoints(&folded, signals);
            }
        }
    }

    inspect_ast_structure(node, src, sym_table, signals);

    if matches!(
        kind,
        "call_expression"
            | "call"
            | "command"
            | "member_expression"
            | "attribute"
            | "subscript_expression"
            | "subscript"
            | "new_expression"
    ) {
        if let Ok(text) = node.utf8_text(src) {
            let compact: String = text
                .lines()
                .take(6)
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(512)
                .collect();
            let compact = collapse_member_access_whitespace(&compact);
            let normalized = normalize_aliased_expression(compact.trim(), sym_table);
            if !call_is_diagnostic(node, src) {
                extract_hardcoded_endpoints(&normalized, signals);
            }
            classify_ast_expression(&normalized, sym_table.allow_bare_exec, signals);
        }
    }
}

pub(super) fn walk_ast_for_signals(
    node: Node<'_>,
    src: &[u8],
    is_scope_entry: bool,
    sym_table: &SymbolTable,
    signals: &mut ScopeSignals,
) {
    let kind = node.kind();

    // Ignore comments completely (eliminating regex false-positives on comments/docstrings!)
    if kind.contains("comment") {
        return;
    }

    // Do not walk into uncalled inner functions when collecting outer scope signals,
    // EXCEPT for Immediately-Invoked Function Expressions (IIFEs: `(() => { ... })()`, `(function(){ ... })()`)
    if !is_scope_entry
        && matches!(
            kind,
            "function_declaration"
                | "method_definition"
                | "function_definition"
                | "method"
                | "arrow_function"
                | "function_expression"
                | "function"
                | "generator_function"
                | "generator_function_declaration"
        )
    {
        let is_iife = node.parent().is_some_and(|p| {
            let pk = p.kind();
            if pk == "call_expression" {
                p.child(0).is_some_and(|c| c.id() == node.id())
            } else if pk == "parenthesized_expression" {
                p.parent().is_some_and(|gp| {
                    gp.kind() == "call_expression" && gp.child(0).is_some_and(|c| c.id() == p.id())
                })
            } else {
                false
            }
        });
        if !is_iife {
            return;
        }
    }

    if kind == "identifier" && !is_scope_entry {
        if let Ok(ident) = node.utf8_text(src) {
            if ident.len() <= 64 {
                signals.referenced_identifiers.insert(ident.to_string());
            }
        }
    }

    inspect_node_expressions(node, kind, src, sym_table, signals);

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ast_for_signals(child, src, false, sym_table, signals);
    }
}

pub(super) fn walk_ast_for_signals_including_functions(
    node: Node<'_>,
    src: &[u8],
    sym_table: &SymbolTable,
    signals: &mut ScopeSignals,
) {
    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }

    inspect_node_expressions(node, kind, src, sym_table, signals);

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ast_for_signals_including_functions(child, src, sym_table, signals);
    }
}
