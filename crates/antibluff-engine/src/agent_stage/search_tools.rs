//! Regex search tool on `ArtifactToolset`: `search_files` with match-centered previews.

use super::ioc_tools::AGENT_TEXT_SCAN_MAX_BYTES;
use super::toolset::ArtifactToolset;
use serde_json::{json, Value};

const SEARCH_MATCHES_CAP: usize = 50;
const SEARCH_PREVIEW_RADIUS: usize = 100;

impl ArtifactToolset {
    pub(super) fn tool_search_files(&self, args: &Value) -> Result<Value, String> {
        let pattern = args
            .get("pattern")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| "search_files needs a `pattern`".to_string())?;
        let regex = regex::Regex::new(pattern)
            .map_err(|e| format!("`{pattern}` is not a valid regex: {e}"))?;
        let prefix = args
            .get("path_prefix")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let include_binary = args
            .get("include_binary")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut matches: Vec<String> = Vec::new();
        let mut skipped_large_files: Vec<String> = Vec::new();
        let mut searched = 0usize;

        for file in &self.artifact.files {
            if let Some(prefix) = prefix {
                if !file.relative_path.starts_with(prefix) {
                    continue;
                }
            }
            if Self::is_binary_kind(file.kind) && !include_binary {
                continue;
            }
            if file.size_bytes > AGENT_TEXT_SCAN_MAX_BYTES {
                skipped_large_files.push(format!(
                    "{} ({} bytes)",
                    file.relative_path, file.size_bytes
                ));
                continue;
            }
            let Ok(bytes) = std::fs::read(&file.absolute_path) else {
                continue;
            };
            searched += 1;
            let lossy = String::from_utf8_lossy(&bytes);
            for (index, line) in lossy.lines().enumerate() {
                let clean = line.trim_start_matches('\u{feff}');
                if let Some(m) = regex.find(clean) {
                    if matches.len() < SEARCH_MATCHES_CAP {
                        let preview = match_centered_preview(clean, m.start(), m.end());
                        matches.push(format!("{}:{}: {}", file.relative_path, index + 1, preview));
                    } else {
                        return Ok(json!({
                            "files_searched": searched,
                            "matches": matches,
                            "truncated": true,
                            "skipped_large_files": skipped_large_files,
                            "note": format!("capped at {SEARCH_MATCHES_CAP} matches; narrow the pattern or the path_prefix"),
                        }));
                    }
                }
            }
        }
        Ok(json!({
            "files_searched": searched,
            "matches": matches,
            "truncated": false,
            "skipped_large_files": skipped_large_files,
        }))
    }
}

/// Extract a bounded preview centered around a regex match byte range so matches
/// inside single-line minified bundles show the matched expression instead of line-0
/// boilerplate.
fn match_centered_preview(line: &str, match_start: usize, match_end: usize) -> String {
    if line.len() <= SEARCH_PREVIEW_RADIUS * 2 {
        return line.trim().to_string();
    }
    let mut lo = match_start.saturating_sub(SEARCH_PREVIEW_RADIUS);
    while lo > 0 && !line.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = (match_end + SEARCH_PREVIEW_RADIUS).min(line.len());
    while hi < line.len() && !line.is_char_boundary(hi) {
        hi += 1;
    }
    let prefix = if lo > 0 { "…" } else { "" };
    let suffix = if hi < line.len() { "…" } else { "" };
    format!("{prefix}{}{suffix}", line[lo..hi].trim())
}
