//! Binary analysis tools on `ArtifactToolset`: `binary_triage`, `binary_strings`, `ghidra_decompile`.

use super::toolset::ArtifactToolset;
use antibluff_core::FileKind;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

const STRINGS_CAP: usize = 80;
const STRINGS_MIN_LEN: usize = 5;
const BINARY_TOOL_MAX_BYTES: u64 = 64 * 1024 * 1024;
const GHIDRA_MAX_BYTES: u64 = 16 * 1024 * 1024;

impl ArtifactToolset {
    pub(super) fn tool_binary_triage(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "binary_triage needs a `path`".to_string())?;
        let file = self.resolve_file(path)?;
        if file.size_bytes > BINARY_TOOL_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes; binary_triage is capped at 64 MB",
                file.relative_path, file.size_bytes
            ));
        }
        let bytes = std::fs::read(&file.absolute_path)
            .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
        let triage = antibluff_binary::goblin_triage::triage_binary(&file.relative_path, &bytes)
            .map_err(|e| format!("triage failed for `{}`: {e}", file.relative_path))?;
        let summary = &triage.summary;
        let findings: Vec<Value> = triage
            .findings
            .iter()
            .map(|f| {
                json!({
                    "rule_id": f.rule_id,
                    "severity": f.severity.to_string(),
                    "title": f.title,
                })
            })
            .collect();
        Ok(json!({
            "path": file.relative_path,
            "format": summary.format,
            "architectures": summary.architectures,
            "stripped": summary.is_stripped,
            "has_rwx_segments": summary.has_rwx_segments,
            "max_section_entropy": summary.max_section_entropy,
            "suspicious_imports": summary.suspicious_imports,
            "suspicious_strings": summary.suspicious_strings,
            "should_escalate_to_ghidra": triage.should_escalate_to_ghidra,
            "findings": findings,
        }))
    }

    pub(super) fn tool_binary_strings(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "binary_strings needs a `path`".to_string())?;
        let min_len = args
            .get("min_len")
            .and_then(Value::as_u64)
            .unwrap_or(STRINGS_MIN_LEN as u64)
            .max(4) as usize;
        let filter = args
            .get("filter")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|f| !f.is_empty());
        let filter_regex = match filter {
            Some(filter) => Some(
                regex::Regex::new(filter)
                    .map_err(|e| format!("`{filter}` is not a valid regex: {e}"))?,
            ),
            None => None,
        };
        let file = self.resolve_file(path)?;
        if file.size_bytes > BINARY_TOOL_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes; binary_strings is capped at 64 MB",
                file.relative_path, file.size_bytes
            ));
        }
        let bytes = std::fs::read(&file.absolute_path)
            .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
        let mut strings: Vec<String> = Vec::new();
        let mut current = String::new();
        for byte in bytes.iter().copied().chain([0u8]) {
            if byte.is_ascii_graphic() || byte == b' ' {
                current.push(byte as char);
            } else {
                if current.len() >= min_len {
                    let candidate = current.trim();
                    if candidate.len() >= min_len
                        && filter_regex
                            .as_ref()
                            .is_none_or(|regex| regex.is_match(candidate))
                    {
                        strings.push(candidate.chars().take(300).collect());
                        if strings.len() >= STRINGS_CAP {
                            break;
                        }
                    }
                }
                current.clear();
            }
        }
        Ok(json!({
            "path": file.relative_path,
            "strings": strings,
            "capped": strings.len() >= STRINGS_CAP,
        }))
    }

    pub(super) fn tool_ghidra_decompile(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "ghidra_decompile needs a `path`".to_string())?;
        let file = self.resolve_file(path)?;
        if !matches!(
            file.kind,
            FileKind::NativeMachO | FileKind::NativeElf | FileKind::NativePe
        ) {
            return Err(format!(
                "`{}` is not a native binary ({:?})",
                file.relative_path, file.kind
            ));
        }
        if file.size_bytes > GHIDRA_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes; Ghidra decompilation is capped at 16 MB",
                file.relative_path, file.size_bytes
            ));
        }
        let Some(env) = &self.ghidra_env else {
            return Err(
                "Ghidra is not installed or not discoverable (ANTIBLUFF_GHIDRA_HEADLESS / GHIDRA_INSTALL_DIR); use `binary_triage` and `binary_strings` instead"
                    .to_string(),
            );
        };
        let max = self.binary_config.max_ghidra_binaries;
        let spent = self.ghidra_runs.fetch_add(1, Ordering::SeqCst);
        if spent >= max {
            return Err(format!(
                "the per-package Ghidra budget is spent ({max} binaries); use the earlier results, `binary_triage`, or `binary_strings`"
            ));
        }
        let cache_path = antibluff_binary::ghidra::ghidra_cache_path(&self.cache_dir, &file.sha256);
        if let Some(cached) = antibluff_binary::ghidra::read_ghidra_cache(&cache_path) {
            return Ok(render_ghidra_result(
                &file.relative_path,
                cached.total_functions,
                &cached.sink_functions,
                true,
            ));
        }
        let output = antibluff_binary::ghidra::run_ghidra_headless(
            env,
            &file.absolute_path,
            &file.relative_path,
            self.binary_config.ghidra_timeout_secs,
        )
        .map_err(|e| format!("Ghidra failed on `{}`: {e}", file.relative_path))?;
        antibluff_binary::ghidra::write_ghidra_cache(
            &cache_path,
            output.total_functions,
            &output.sink_functions,
        );
        let findings: Vec<Value> = output
            .findings
            .iter()
            .map(|f| {
                json!({
                    "rule_id": f.rule_id,
                    "severity": f.severity.to_string(),
                    "title": f.title,
                })
            })
            .collect();
        let mut result = render_ghidra_result(
            &file.relative_path,
            output.total_functions,
            &output.sink_functions,
            false,
        );
        result["findings"] = json!(findings);
        Ok(result)
    }
}

fn render_ghidra_result(
    relative_path: &str,
    total_functions: usize,
    sinks: &[antibluff_core::GhidraDecompiledFunction],
    from_cache: bool,
) -> Value {
    let functions: Vec<Value> = sinks
        .iter()
        .take(6)
        .map(|sink| {
            json!({
                "name": sink.name,
                "address": sink.address,
                "matched_sinks": sink.matched_sinks,
                "callers": sink.callers,
                "callees": sink.callees,
                "decompiled_c": sink.decompiled_c.chars().take(2_000).collect::<String>(),
            })
        })
        .collect();
    json!({
        "path": relative_path,
        "total_functions": total_functions,
        "sink_functions": functions,
        "from_cache": from_cache,
    })
}
