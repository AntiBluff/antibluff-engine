//! Lightweight pre-flight token-density estimation and budget-aware code chunking for Jev.
//!
//! Minified JavaScript, hex/escape tables, and punctuation-heavy bundles can approach
//! 1 token per character under BPE tokenizers, causing chunks sized strictly by character
//! count (`JEV_PART_CHARS`) to exceed a local `systemone` model's context window. This
//! module estimates token density in O(n) without external tokenizer dependencies and
//! sizes chunks below a configurable prompt token budget while leaving normal code
//! splitting unchanged.

use super::catalog::PART_OVERLAP;
use super::request::{code_parts_with_limit, AuditUnit, PackageState};
use super::resolve::ResolvedQuestion;

/// Default soft prompt-token ceiling for `systemone` endpoints (e.g. local `tev1` with a
/// 2048-token context window, leaving headroom for tokenizer variance).
pub const DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS: usize = 1900;

/// Fixed prompt-template and JSON envelope overhead (in tokens) added by SystemOne around
/// the serialized state and single-question prompt.
const SYSTEMONE_TEMPLATE_OVERHEAD_TOKENS: usize = 240;

/// Floor on proactive chunk length in characters so pathological inputs (e.g. dense
/// multibyte UTF-8 runs) still make steady forward progress without exploding part counts.
const MIN_PROACTIVE_PART_CHARS: usize = 128;

/// Estimate BPE token count for `text` in a single O(n) pass.
///
/// The estimator intentionally tracks character classes that drive BPE token inflation in
/// minified or obfuscated code:
/// - ASCII alphabetic/underscore runs split at camelCase/mixed-case boundaries (`ceil(len / 4)`).
/// - ASCII digits count 1 token each (matching Qwen/Llama single-digit BPE tokenization).
/// - ASCII punctuation/operators count 1 token each (capturing dense minified syntax and
///   JSON-escaped quotes/backslashes).
/// - Non-ASCII characters count `len_utf8()` tokens (conservative byte-level BPE bound).
/// - Single spaces before words/punctuation merge into the next token; indentation runs
///   count `ceil(extra / 4)`.
pub fn estimate_token_count(text: &str) -> usize {
    let mut tokens = 0usize;
    let mut word_len = 0usize;
    let mut last_was_lower = false;
    let mut space_run = 0usize;

    let flush_word = |tokens: &mut usize, word_len: &mut usize, last_was_lower: &mut bool| {
        if *word_len > 0 {
            *tokens += (*word_len).div_ceil(4);
            *word_len = 0;
        }
        *last_was_lower = false;
    };

    let flush_spaces = |tokens: &mut usize, space_run: &mut usize, merge_one: bool| {
        if *space_run > 0 {
            let unmerged = if merge_one {
                (*space_run).saturating_sub(1)
            } else {
                *space_run
            };
            if unmerged > 0 {
                *tokens += unmerged.div_ceil(4);
            }
            *space_run = 0;
        }
    };

    for ch in text.chars() {
        if ch.is_ascii_alphabetic() || ch == '_' {
            flush_spaces(&mut tokens, &mut space_run, true);
            let is_upper = ch.is_ascii_uppercase();
            if word_len > 0 && last_was_lower && is_upper {
                // Split camelCase / mixed-case base64 runs so random high-entropy strings
                // are not underestimated as long dictionary words.
                flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            }
            word_len += 1;
            last_was_lower = ch.is_ascii_lowercase();
        } else if ch == ' ' || ch == '\t' {
            flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            space_run += 1;
        } else if ch.is_ascii_digit() {
            flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            flush_spaces(&mut tokens, &mut space_run, true);
            tokens += 1;
        } else if ch == '\n' || ch == '\r' {
            flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            flush_spaces(&mut tokens, &mut space_run, false);
            tokens += 1;
        } else if ch.is_ascii_punctuation() {
            flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            flush_spaces(&mut tokens, &mut space_run, true);
            tokens += 1;
        } else if ch.is_ascii() {
            flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            flush_spaces(&mut tokens, &mut space_run, false);
            tokens += 1;
        } else {
            flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
            flush_spaces(&mut tokens, &mut space_run, false);
            tokens += ch.len_utf8();
        }
    }

    flush_word(&mut tokens, &mut word_len, &mut last_was_lower);
    flush_spaces(&mut tokens, &mut space_run, false);
    tokens
}

/// Estimate the non-code prompt token overhead for one Jev request (package facts, slice
/// metadata, the longest resolved question, and fixed SystemOne template framing).
pub fn estimate_request_overhead_tokens(
    package: &PackageState,
    unit: &AuditUnit,
    questions: &[ResolvedQuestion],
) -> usize {
    let mut overhead = SYSTEMONE_TEMPLATE_OVERHEAD_TOKENS;
    for field in [
        package.name.as_str(),
        package.version.as_str(),
        package.ecosystem.as_str(),
        package.how_it_runs.as_str(),
        package.declared_summary.as_str(),
        package.declared_author.as_str(),
        package.declared_repository.as_str(),
        package.verified_trusted_publisher.as_str(),
        unit.file_path.as_str(),
        unit.language.as_str(),
        unit.trigger_reason.as_str(),
    ] {
        overhead += estimate_token_count(field);
    }
    for src in &unit.sources {
        overhead += estimate_token_count(src) + 2;
    }
    for sink in &unit.sinks {
        overhead += estimate_token_count(sink) + 2;
    }
    let max_question_tokens = questions
        .iter()
        .map(|q| {
            estimate_token_count(&q.id)
                + estimate_token_count(&q.instructions)
                + estimate_token_count(&q.yes)
                + estimate_token_count(&q.no)
        })
        .max()
        .unwrap_or(0);
    overhead + max_question_tokens
}

/// Split `code` into parts obeying both `max_chars` (clamped to `>= 400`) and an optional
/// per-chunk `max_code_tokens` budget.
///
/// When `max_code_tokens` is `None`, delegates directly to [`code_parts_with_limit`].
/// When every char-bounded window already fits within `max_code_tokens` (typical for
/// formatted source code), the resulting split points match [`code_parts_with_limit`].
pub fn code_parts_with_token_budget(
    code: &str,
    max_chars: usize,
    max_code_tokens: Option<usize>,
) -> Vec<String> {
    let Some(token_budget) = max_code_tokens else {
        return code_parts_with_limit(code, max_chars);
    };
    let char_limit = max_chars.max(400);
    let token_limit = token_budget.max(64);
    let chars: Vec<char> = code.chars().collect();
    if chars.len() <= char_limit && estimate_token_count(code) <= token_limit {
        return vec![code.to_string()];
    }

    // Build byte-offset table so candidate slices can be checked without allocating.
    let mut byte_offsets: Vec<usize> = Vec::with_capacity(chars.len() + 1);
    for (byte_idx, _) in code.char_indices() {
        byte_offsets.push(byte_idx);
    }
    byte_offsets.push(code.len());

    let mut parts = Vec::new();
    let mut pos = 0usize;
    while pos < chars.len() {
        let max_end = (pos + char_limit).min(chars.len());
        let window_str = &code[byte_offsets[pos]..byte_offsets[max_end]];
        let mut end = if estimate_token_count(window_str) <= token_limit {
            max_end
        } else {
            let min_end = (pos + MIN_PROACTIVE_PART_CHARS).min(max_end);
            let mut lo = min_end;
            let mut hi = max_end;
            while lo < hi {
                let mid = lo + (hi - lo).div_ceil(2);
                let candidate = &code[byte_offsets[pos]..byte_offsets[mid]];
                if estimate_token_count(candidate) <= token_limit {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            lo
        };

        if end < chars.len() {
            let half = pos + (end - pos) / 2;
            if let Some(newline) = (half..end).rev().find(|&i| chars[i] == '\n') {
                end = newline + 1;
            }
        }

        parts.push(code[byte_offsets[pos]..byte_offsets[end]].to_string());
        if end >= chars.len() {
            break;
        }
        let overlap = PART_OVERLAP.min((end - pos) / 4);
        pos = (end - overlap).max(pos + 1);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimator_distinguishes_normal_code_from_dense_minified_and_hex() {
        let normal = "const express = require('express');\nfunction handleRequest(req, res) {\n  return res.json({ status: 'ok' });\n}\n".repeat(16);
        let minified = "a=b[c](d,e),f=g?h(0x1f,0x2a):i[j](\"x\\ny\");".repeat(44);
        let hex_table = "0x4f,0x3a,0x1c,0x9e,0x7b,0x2d,0x88,0x01,".repeat(46);

        let normal_density = estimate_token_count(&normal) as f64 / normal.len() as f64;
        let minified_density = estimate_token_count(&minified) as f64 / minified.len() as f64;
        let hex_density = estimate_token_count(&hex_table) as f64 / hex_table.len() as f64;

        assert!(
            normal_density < 0.55,
            "expected normal code density < 0.55 tok/char, got {normal_density:.3}"
        );
        assert!(
            minified_density > 0.75,
            "expected minified JS density > 0.75 tok/char, got {minified_density:.3}"
        );
        assert!(
            hex_density > 0.85,
            "expected hex table density > 0.85 tok/char, got {hex_density:.3}"
        );
    }

    #[test]
    fn normal_code_under_budget_keeps_single_part_while_dense_minified_splits_proactively() {
        let normal =
            "function greetUser(name) {\n  const message = 'hello ' + name;\n  return message;\n}\n"
                .repeat(24);
        assert!(normal.len() <= 2000);
        let normal_parts = code_parts_with_token_budget(&normal, 2000, Some(1400));
        assert_eq!(
            normal_parts.len(),
            1,
            "normal 2000-char code should stay in 1 part under a 1400-token budget"
        );
        assert_eq!(normal_parts[0], normal);

        let dense_minified = "a=b[c](d,e),f=g?h(0x1f,0x2a):i[j](\"x\\ny\");".repeat(48);
        assert!(dense_minified.len() <= 2050);
        let dense_parts = code_parts_with_token_budget(&dense_minified, 2050, Some(1000));
        assert!(
            dense_parts.len() >= 2,
            "dense minified chunk should split proactively before hitting HTTP 400"
        );
        for part in &dense_parts {
            assert!(
                estimate_token_count(part) <= 1000,
                "each proactive part should fit within the token budget, got {}",
                estimate_token_count(part)
            );
        }
    }

    #[test]
    fn disabled_token_budget_matches_code_parts_with_limit_exactly() {
        let code = "a=b[c](d,e),f=g?h(0x1f,0x2a):i[j](\"x\\ny\");\n".repeat(120);
        assert_eq!(
            code_parts_with_token_budget(&code, 1200, None),
            code_parts_with_limit(&code, 1200)
        );
    }

    #[test]
    fn dense_multibyte_unicode_terminates_cleanly_with_minimum_progress() {
        let zwc = "\u{200C}".repeat(400);
        let parts = code_parts_with_token_budget(&zwc, 1000, Some(128));
        assert!(parts.len() >= 3);
        assert!(parts.iter().all(|p| !p.is_empty()));
    }
}
