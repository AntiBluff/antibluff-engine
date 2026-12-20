//! Adversarial-safe, rank-never-drop bundle closure slicer (`rank_bundle_closures`).
//!
//! Splits large JS/TS bundles across module/window boundaries, scores **100%** of
//! closures by behavioral capability co-occurrence (never skipping modules by
//! `node_modules/` comments or library names), and returns the highest-risk closures
//! with exact character offsets so the agent can inspect them directly.

use super::ioc_tools::{
    ipv4_regex, is_public_ipv4, AGENT_TEXT_SCAN_MAX_BYTES, SUSPICIOUS_HOST_MARKERS,
};
use super::toolset::ArtifactToolset;
use crate::jev_inputs::capabilities::{capabilities_of_lower, capability_score};
use serde_json::{json, Value};
use std::sync::OnceLock;

const WINDOW_CHARS: usize = 8_000;
const WINDOW_STEP: usize = 7_000;
const EXCERPT_CHARS: usize = 1_600;
const DEFAULT_TOP_K: usize = 8;
const MAX_TOP_K: usize = 12;

fn module_boundary_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r"(?:__commonJS\s*\(|__esm\s*\(|__webpack_modules__|define\s*\(\s*['\x22])",
        )
        .expect("valid module boundary regex")
    })
}

pub(super) struct RankedClosure {
    pub(super) score: usize,
    pub(super) char_offset: usize,
    pub(super) approx_line: usize,
    pub(super) capabilities: Vec<&'static str>,
    pub(super) signals: Vec<&'static str>,
    pub(super) excerpt: String,
}

impl ArtifactToolset {
    pub(super) fn tool_rank_bundle_closures(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "rank_bundle_closures needs a `path`".to_string())?;
        let top_k = args
            .get("top_k")
            .and_then(Value::as_u64)
            .map(|v| (v as usize).clamp(1, MAX_TOP_K))
            .unwrap_or(DEFAULT_TOP_K);
        let file = self.resolve_file(path)?;
        if Self::is_binary_kind(file.kind) {
            return Err(format!(
                "`{}` is a {:?} file; use `binary_triage` or `binary_strings`",
                file.relative_path, file.kind
            ));
        }
        if file.size_bytes > AGENT_TEXT_SCAN_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes; `rank_bundle_closures` is capped at 16 MB",
                file.relative_path, file.size_bytes
            ));
        }
        let text = Self::read_normalized_text(file)?;
        let (total_closures, ranked) = rank_closures_in_text(&text, top_k);
        let items: Vec<Value> = ranked
            .into_iter()
            .map(|c| {
                json!({
                    "score": c.score,
                    "char_offset": c.char_offset,
                    "approx_line": c.approx_line,
                    "capabilities": c.capabilities,
                    "signals": c.signals,
                    "excerpt": c.excerpt,
                })
            })
            .collect();

        Ok(json!({
            "path": file.relative_path,
            "total_bytes": file.size_bytes,
            "total_closures_scanned": total_closures,
            "top_closures": items,
        }))
    }
}

/// Split `text` into non-skipped module closures (or overlapping windows if no
/// bundler markers exist), score every slice in O(N) total time, and return top `top_k`.
pub(super) fn rank_closures_in_text(text: &str, top_k: usize) -> (usize, Vec<RankedClosure>) {
    let byte_spans = collect_closure_spans(text);
    let total = byte_spans.len();
    let mut scored: Vec<RankedClosure> = Vec::new();
    let mut prev_byte = 0usize;
    let mut running_chars = 0usize;
    let mut running_lines = 1usize;

    for (idx, &(start, end)) in byte_spans.iter().enumerate() {
        if start > prev_byte {
            let gap = &text[prev_byte..start];
            running_chars += gap.chars().count();
            running_lines += gap.bytes().filter(|&b| b == b'\n').count();
            prev_byte = start;
        }
        if let Some(closure) =
            score_closure(&text[start..end], idx, total, running_chars, running_lines)
        {
            scored.push(closure);
        }
    }

    scored.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.char_offset.cmp(&b.char_offset))
    });
    scored.truncate(top_k);
    (total, scored)
}

fn collect_closure_spans(text: &str) -> Vec<(usize, usize)> {
    let mut byte_spans = Vec::new();
    let mut boundary_starts: Vec<usize> = module_boundary_regex()
        .find_iter(text)
        .map(|m| m.start())
        .collect();

    if boundary_starts.len() >= 3 {
        if boundary_starts[0] > 0 {
            boundary_starts.insert(0, 0);
        }
        for i in 0..boundary_starts.len() {
            let start = boundary_starts[i];
            let end = boundary_starts.get(i + 1).copied().unwrap_or(text.len());
            push_subwindows(text, start, end, &mut byte_spans);
        }
    } else {
        push_subwindows(text, 0, text.len(), &mut byte_spans);
    }
    byte_spans
}

fn score_closure(
    slice: &str,
    idx: usize,
    total: usize,
    char_offset: usize,
    approx_line: usize,
) -> Option<RankedClosure> {
    let lower = slice.to_ascii_lowercase();
    let caps = capabilities_of_lower(&lower);
    if caps.is_empty() {
        return None;
    }
    let mut score = capability_score(&caps);
    let mut signals = Vec::new();
    let has = |c: &str| caps.contains(&c);

    if has("secrets") && has("network") {
        score += 3;
        signals.push("secrets+network");
    }
    if has("execution") && has("decoding") {
        score += 3;
        signals.push("execution+decoding");
    }
    if SUSPICIOUS_HOST_MARKERS.iter().any(|m| lower.contains(m)) {
        score += 4;
        signals.push("suspicious_host_or_webhook");
    }
    if ipv4_regex()
        .find_iter(slice)
        .any(|m| is_public_ipv4(m.as_str()))
    {
        score += 3;
        signals.push("raw_ipv4");
    }
    if idx < 2 || idx + 2 >= total {
        score += 2;
        signals.push("entry_or_tail_position");
    }

    Some(RankedClosure {
        score,
        char_offset,
        approx_line,
        capabilities: caps,
        signals,
        excerpt: slice.chars().take(EXCERPT_CHARS).collect(),
    })
}

fn push_subwindows(text: &str, start: usize, end: usize, out: &mut Vec<(usize, usize)>) {
    if end <= start {
        return;
    }
    if end - start <= WINDOW_CHARS * 2 {
        out.push((start, end));
        return;
    }
    let mut cur = start;
    while cur < end {
        let mut win_end = (cur + WINDOW_CHARS).min(end);
        while win_end < end && !text.is_char_boundary(win_end) {
            win_end += 1;
        }
        out.push((cur, win_end));
        if win_end >= end {
            break;
        }
        let mut next = (cur + WINDOW_STEP).min(end);
        while next < end && !text.is_char_boundary(next) {
            next += 1;
        }
        if next <= cur {
            break;
        }
        cur = next;
    }
}
