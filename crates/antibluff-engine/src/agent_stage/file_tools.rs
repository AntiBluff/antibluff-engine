//! File-oriented tools on `ArtifactToolset`: `list_files`, `read_file`, `read_manifest`.

use super::toolset::ArtifactToolset;
use antibluff_core::FileKind;
use serde_json::{json, Value};

/// Read cap per `read_file` call: enough to read a suspicious function whole, small
/// enough that a model cannot dump the package into the transcript.
const READ_CHARS_CAP: usize = 8_000;
const READ_LINES_CAP: usize = 400;
/// Files larger than this refuse `read_file` (point the model at search/triage).
const READ_FILE_MAX_BYTES: u64 = 8 * 1024 * 1024;
const LIST_FILES_CAP: usize = 400;
const MANIFEST_CHARS_CAP: usize = 6_000;

impl ArtifactToolset {
    pub(super) fn tool_list_files(&self, args: &Value) -> Result<Value, String> {
        let prefix = args
            .get("path_prefix")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let mut rows: Vec<String> = Vec::new();
        let mut total = 0usize;
        for file in &self.artifact.files {
            if let Some(prefix) = prefix {
                if !file.relative_path.starts_with(prefix) {
                    continue;
                }
            }
            total += 1;
            if rows.len() < LIST_FILES_CAP {
                rows.push(format!(
                    "{} | {:?} | {} bytes | sha256:{:.8}",
                    file.relative_path, file.kind, file.size_bytes, file.sha256
                ));
            }
        }
        let mut text = rows.join("\n");
        if total > LIST_FILES_CAP {
            text.push_str(&format!(
                "\n… {total} files total; listing capped at {LIST_FILES_CAP} — narrow with `path_prefix` or use `search_files`."
            ));
        } else if total == 0 {
            text.push_str("(no files match)");
        }
        Ok(json!({ "files": total, "listing": text }))
    }

    pub(super) fn tool_read_file(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "read_file needs a `path`".to_string())?;
        let file = self.resolve_file(path)?;
        if Self::is_binary_kind(file.kind) {
            return Err(format!(
                "`{}` is a {:?} file; use `binary_triage` or `binary_strings` for it",
                file.relative_path, file.kind
            ));
        }
        if file.size_bytes > READ_FILE_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes, too large to read whole; use `search_files` with a pattern, or `binary_strings` if it is opaque",
                file.relative_path, file.size_bytes
            ));
        }
        let text = Self::read_normalized_text(file)?;
        let lines: Vec<&str> = text.lines().collect();
        if lines.is_empty() {
            return Ok(json!({
                "path": file.relative_path,
                "total_lines": 0,
                "returned_lines": "0-0",
                "truncated": false,
                "content": "",
            }));
        }
        let start = args
            .get("start_line")
            .and_then(Value::as_u64)
            .map(|v| v.max(1) as usize)
            .unwrap_or(1);
        let requested_end = args
            .get("end_line")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(lines.len());
        let end = requested_end.min(lines.len());
        if start > end {
            return Err(format!(
                "`start_line` {start} is past `end_line` {end} (the file has {} lines)",
                lines.len()
            ));
        }
        if end - start + 1 > READ_LINES_CAP {
            return Err(format!(
                "the requested range is {} lines; `read_file` serves at most {READ_LINES_CAP} lines per call",
                end - start + 1
            ));
        }
        let mut content: String = lines[start - 1..end].join("\n");
        let char_offset = args
            .get("char_offset")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(0);
        let total_chars = content.chars().count();
        let mut truncated = false;
        if char_offset > 0 || total_chars > READ_CHARS_CAP {
            let start_char = char_offset.min(total_chars);
            content = content
                .chars()
                .skip(start_char)
                .take(READ_CHARS_CAP)
                .collect();
            truncated = start_char + READ_CHARS_CAP < total_chars;
        }
        Ok(json!({
            "path": file.relative_path,
            "total_lines": lines.len(),
            "total_chars": total_chars,
            "char_offset": char_offset,
            "returned_lines": format!("{start}-{end}"),
            "truncated": truncated,
            "content": content,
        }))
    }

    pub(super) fn tool_read_manifest(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let file = match path {
            Some(path) => self.resolve_file(path)?,
            None => self
                .artifact
                .files
                .iter()
                .find(|f| f.kind == FileKind::ManifestJson && !f.relative_path.contains('/'))
                .ok_or_else(|| {
                    "no top-level manifest found; call `list_files` and pass a `path`".to_string()
                })?,
        };
        if file.size_bytes > READ_FILE_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes, too large to read as a manifest; use `search_files`",
                file.relative_path, file.size_bytes
            ));
        }
        let bytes = std::fs::read(&file.absolute_path)
            .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
        let raw = String::from_utf8_lossy(&bytes);
        let mut content = match serde_json::from_str::<Value>(&raw) {
            Ok(parsed) => {
                serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| raw.into_owned())
            }
            Err(_) => raw.into_owned(),
        };
        let truncated = content.chars().count() > MANIFEST_CHARS_CAP;
        if truncated {
            content = content.chars().take(MANIFEST_CHARS_CAP).collect();
        }
        Ok(json!({
            "path": file.relative_path,
            "truncated": truncated,
            "content": content,
        }))
    }
}
