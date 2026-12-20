//! Tier 2 word-vector / subword concept-space expression matcher.

use super::super::ScopeSignals;
use super::word_vectors::{
    subword_vector_similarity, tokenize_callee_subwords, CRED_ANCHORS, DECODE_ANCHORS,
    EXEC_ANCHORS, FS_ANCHORS, NET_ANCHORS, STOPWORDS,
};

/// Tier 2 Word-Vector / Subword Concept Matcher:
/// Evaluates AST call expressions against 5 broad capability concept centroids and records matches
/// with `vector_sim:<CONCEPT>(<callee>, sim=0.XX)` provenance so Stage 4 (`antibluff-llm`) knows
/// how the signal was found.
pub(super) fn classify_ast_expression_by_word_vectors(
    expr: &str,
    matched_exact_source: bool,
    matched_exact_sink: bool,
    matched_exact_fs: bool,
    matched_exact_decode: bool,
    signals: &mut ScopeSignals,
) {
    let Some(open_paren) = expr.find('(') else {
        return;
    };
    let callee_raw = expr[..open_paren].trim();
    if callee_raw.is_empty()
        || callee_raw.len() > 96
        || callee_raw.starts_with('/')
        || callee_raw.starts_with('[')
        || callee_raw.starts_with('"')
        || callee_raw.starts_with('\'')
    {
        return;
    }
    let lower_callee = callee_raw.to_ascii_lowercase();
    if lower_callee.contains("error")
        || lower_callee.contains("exception")
        || lower_callee.contains("warning")
        || lower_callee.contains("schema")
        || lower_callee.contains("signer")
        || lower_callee.contains("parser")
        || lower_callee.contains("validator")
        || lower_callee.contains("cookie")
        || lower_callee.starts_with("_rewrite_")
        || lower_callee.starts_with("rewrite_")
        || lower_callee.starts_with("normalize")
        || lower_callee.starts_with("_normalize")
        || lower_callee.starts_with("sanitize")
    {
        return;
    }
    let args_raw = &expr[open_paren..];

    let subwords = tokenize_callee_subwords(callee_raw);
    if subwords.is_empty() {
        return;
    }

    if let Some(last_tok) = subwords.last() {
        if matches!(
            last_tok.as_str(),
            "map"
                | "filter"
                | "reduce"
                | "foreach"
                | "find"
                | "some"
                | "every"
                | "slice"
                | "splice"
                | "join"
                | "split"
                | "replace"
                | "trim"
                | "keys"
                | "values"
                | "entries"
                | "push"
                | "pop"
                | "shift"
                | "includes"
                | "indexof"
                | "tostring"
                | "hasownproperty"
        ) {
            return;
        }
    }
    let meaningful: Vec<&str> = subwords
        .iter()
        .map(String::as_str)
        .filter(|w| !STOPWORDS.contains(w))
        .collect();
    if meaningful.is_empty() {
        return;
    }

    let best_sim = |anchors: &[(&'static str, f64)]| -> Option<(&'static str, f64)> {
        let mut best: Option<(&str, f64)> = None;
        for &token in &meaningful {
            for &(anchor, weight) in anchors {
                let sim = subword_vector_similarity(token, anchor) * weight;
                if sim >= 0.76 && best.is_none_or(|(_, b_sim)| sim > b_sim) {
                    best = Some((anchor, sim));
                }
            }
        }
        best
    };

    if !matched_exact_source {
        if let Some((anchor, sim)) = best_sim(CRED_ANCHORS) {
            signals.sources_env_cred.insert(format!(
                "vector_sim:CREDENTIAL_SOURCE({}, anchor={}, sim={:.2})",
                callee_raw, anchor, sim
            ));
        }
    }

    if !matched_exact_sink {
        if let Some((anchor, sim)) = best_sim(NET_ANCHORS) {
            let is_non_egress_util = subwords.iter().any(|w| {
                matches!(
                    w.as_str(),
                    "animation"
                        | "frame"
                        | "idle"
                        | "error"
                        | "errors"
                        | "parse"
                        | "parser"
                        | "date"
                        | "methods"
                        | "status"
                        | "header"
                        | "headers"
                        | "server"
                        | "create"
                        | "is"
                        | "validate"
                        | "check"
                        | "redirect"
                        | "destination"
                        | "stack"
                        | "trace"
                        | "timeout"
                        | "timeouts"
                        | "unref"
                        | "includes"
                )
            });
            let has_net_context = anchor != "request"
                || args_raw.contains("url:")
                || args_raw.contains("method:")
                || args_raw.contains("http://")
                || args_raw.contains("https://")
                || subwords
                    .iter()
                    .any(|w| matches!(w.as_str(), "helpers" | "http" | "client" | "net" | "api"));

            if !is_non_egress_util && has_net_context {
                signals.sinks_network.insert(format!(
                    "vector_sim:NETWORK_SINK({}, anchor={}, sim={:.2})",
                    callee_raw, anchor, sim
                ));
            }
        }
    }

    if !matched_exact_sink {
        if let Some((anchor, sim)) = best_sim(EXEC_ANCHORS) {
            signals.sinks_exec.insert(format!(
                "vector_sim:EXEC_SINK({}, anchor={}, sim={:.2})",
                callee_raw, anchor, sim
            ));
        }
    }

    if !matched_exact_fs {
        if let Some((anchor, sim)) = best_sim(FS_ANCHORS) {
            signals.fs_mutations.insert(format!(
                "vector_sim:FS_MUTATION({}, anchor={}, sim={:.2})",
                callee_raw, anchor, sim
            ));
        }
    }

    if !matched_exact_decode {
        if let Some((anchor, sim)) = best_sim(DECODE_ANCHORS) {
            signals.transforms_decode.insert(format!(
                "vector_sim:DECODE_TRANSFORM({}, anchor={}, sim={:.2})",
                callee_raw, anchor, sim
            ));
        }
    }
}
