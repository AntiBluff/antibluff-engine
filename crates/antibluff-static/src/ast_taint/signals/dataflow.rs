//! Identifier-boundary API matching and intra-scope argument-level dataflow.

use super::super::{
    collect_assignments, collect_identifiers, identifier_tokens, normalize_aliased_expression,
    visit_sink_calls, SymbolTable,
};
use std::collections::BTreeSet;
use tree_sitter::Node;

/// Identifier-boundary-aware substring match. The character before the match must not be part
/// of an identifier or a path (`a-zA-Z0-9_$/.-`); if the pattern does not already end in a
/// delimiter (`(`, `[`, `/`), the character after must not continue an identifier.
pub(crate) fn contains_api_token(expr: &str, pat: &str) -> bool {
    let bytes = expr.as_bytes();
    let pb = pat.as_bytes();
    let pat_closed = pat.ends_with('(') || pat.ends_with('[') || pat.ends_with('/');
    let mut from = 0;
    while let Some(pos) = expr[from..].find(pat) {
        let start = from + pos;
        let end = start + pb.len();
        let before_ok = start == 0
            || {
                let c = bytes[start - 1] as char;
                !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '/' | '-'))
            }
            || pat.starts_with('.')
            || pat.starts_with('/');
        let after_ok = pat_closed || end >= bytes.len() || {
            let c = bytes[end] as char;
            !(c.is_ascii_alphanumeric() || c == '_' || c == '$')
        };
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
        if from >= expr.len() {
            break;
        }
    }
    false
}

/// Whether, inside `scope`, a value derived from any `source_pats` API reaches an argument of a
/// call whose callee matches one of `sink_pats`. Tracks direct use (`fetch(u, process.env)`),
/// single assignments (`const t = process.env.X; fetch(u, {h: t})`), destructuring, and
/// transitive assignments up to three hops. This is what separates "reads env and also does
/// HTTP somewhere in the same function" from "sends env data over HTTP".
pub(crate) fn has_argument_level_flow(
    scope: Node<'_>,
    src: &[u8],
    sym_table: &SymbolTable,
    source_pats: &[&str],
    sink_pats: &[&str],
) -> bool {
    has_argument_level_flow_filtered(scope, src, sym_table, source_pats, sink_pats, &|_| true)
}

/// Like [`has_argument_level_flow`], but a text fragment only counts as a taint source when it
/// matches a source pattern *and* passes `source_filter`. Used to require that the value reaching
/// the sink is actually sensitive (a secret-bearing variable, a credential file, a whole-env dump)
/// rather than a lone `os.platform()` used to build a download URL.
pub(crate) fn has_argument_level_flow_filtered(
    scope: Node<'_>,
    src: &[u8],
    sym_table: &SymbolTable,
    source_pats: &[&str],
    sink_pats: &[&str],
    source_filter: &dyn Fn(&str) -> bool,
) -> bool {
    let is_source_text = |t: &str| {
        let raw_match = source_pats.iter().any(|p| contains_api_token(t, p)) && source_filter(t);
        if raw_match || (sym_table.aliases.is_empty() && sym_table.string_consts.is_empty()) {
            return raw_match;
        }
        let norm = normalize_aliased_expression(t.trim(), sym_table);
        source_pats.iter().any(|p| contains_api_token(&norm, p)) && source_filter(&norm)
    };

    let mut assignments: Vec<(Vec<String>, String)> = Vec::new();
    collect_assignments(scope, src, &mut assignments);

    let mut tainted: BTreeSet<String> = BTreeSet::new();
    for _ in 0..3 {
        let mut changed = false;
        for (lhs, rhs) in &assignments {
            let rhs_tainted =
                is_source_text(rhs) || identifier_tokens(rhs).iter().any(|i| tainted.contains(i));
            if rhs_tainted {
                for l in lhs {
                    if tainted.insert(l.clone()) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut found = false;
    visit_sink_calls(scope, src, sym_table, sink_pats, &mut |args: Node<'_>| {
        if found {
            return;
        }
        let Ok(args_text) = args.utf8_text(src) else {
            return;
        };
        if is_source_text(args_text) {
            found = true;
            return;
        }
        if !tainted.is_empty() {
            let mut idents = Vec::new();
            collect_identifiers(args, src, &mut idents);
            if idents.iter().any(|i| tainted.contains(i)) {
                found = true;
            }
        }
    });
    found
}
