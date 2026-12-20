//! Analysis and skill tools on `ArtifactToolset`: `decode_payload`, `yara_scan`, `load_skill`.

use super::toolset::ArtifactToolset;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

const DECODE_INPUT_MAX_BYTES: u64 = 2 * 1024 * 1024;
const YARA_SCAN_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// `load_skill` calls one package's audit may spend: the catalog is advisory
/// context, and a model that loads everything is avoiding the investigation.
pub(super) const SKILL_LOADS_CAP: usize = 5;

impl ArtifactToolset {
    pub(super) fn tool_decode_payload(&self, args: &Value) -> Result<Value, String> {
        let (relative_path, text): (String, String) =
            if let Some(inline) = args.get("text").and_then(Value::as_str) {
                ("(inline string)".to_string(), inline.to_string())
            } else {
                let path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "decode_payload needs `text` or `path`".to_string())?;
                let file = self.resolve_file(path)?;
                if file.size_bytes > DECODE_INPUT_MAX_BYTES {
                    return Err(format!(
                        "`{}` is too large to decode whole ({} bytes)",
                        file.relative_path, file.size_bytes
                    ));
                }
                let bytes = std::fs::read(&file.absolute_path)
                    .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
                let text = match antibluff_static::deobfuscate::normalize_source_bytes(
                    &file.relative_path,
                    &bytes,
                ) {
                    Some(normalized) => normalized.text,
                    None => String::from_utf8_lossy(&bytes).into_owned(),
                };
                (file.relative_path.clone(), text)
            };
        let output = antibluff_static::deobfuscate::analyze_and_deobfuscate(&relative_path, &text);
        let decoded: Vec<Value> = output
            .decoded_payloads
            .iter()
            .map(|payload| {
                json!({
                    "encoding_chain": payload.encoding_chain,
                    "line": payload.line_number,
                    "decoded_text": payload
                        .decoded_text
                        .chars()
                        .take(2_000)
                        .collect::<String>(),
                })
            })
            .collect();
        let findings: Vec<Value> = output
            .findings
            .iter()
            .map(|f| {
                json!({
                    "rule_id": f.rule_id,
                    "severity": f.severity.to_string(),
                    "title": f.title,
                    "line": f.start_line,
                })
            })
            .collect();
        Ok(json!({
            "input": relative_path,
            "decoded_payloads": decoded,
            "deobfuscation_findings": findings,
        }))
    }

    pub(super) fn tool_yara_scan(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "yara_scan needs a `path`".to_string())?;
        let file = self.resolve_file(path)?;
        if file.size_bytes > YARA_SCAN_MAX_BYTES {
            return Err(format!(
                "`{}` is too large for yara_scan ({} bytes; cap is 16 MB)",
                file.relative_path, file.size_bytes
            ));
        }
        let bytes = std::fs::read(&file.absolute_path)
            .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
        let findings = self
            .static_analyzer
            .yara_engine()
            .scan_bytes(&file.relative_path, &bytes);
        let hits: Vec<Value> = findings
            .iter()
            .map(|f| {
                json!({
                    "rule_id": f.rule_id,
                    "severity": f.severity.to_string(),
                    "confidence": f.confidence.to_string(),
                    "line": f.start_line,
                    "title": f.title,
                })
            })
            .collect();
        Ok(json!({
            "path": file.relative_path,
            "hits": hits,
        }))
    }

    /// Serve one detection skill's guidance from the in-memory catalog. The
    /// ids come from the referral context's catalog section; a wrong guess
    /// lists the valid ones so the model can route around its own typo.
    pub(super) fn tool_load_skill(&self, args: &Value) -> Result<Value, String> {
        let id = args
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                "load_skill needs an `id` from the USER DETECTION SKILLS section".to_string()
            })?;
        let entry = self.skills.find(id).ok_or_else(|| {
            format!(
                "`{id}` is not a detection skill on this machine; the available ids are: {}",
                self.skills.ids().join(", ")
            )
        })?;
        let spent = self.skill_loads.fetch_add(1, Ordering::Relaxed);
        if spent >= SKILL_LOADS_CAP {
            return Err(format!(
                "the per-package skill budget is spent ({SKILL_LOADS_CAP} loads); work with the guidance you have and continue the investigation"
            ));
        }
        Ok(json!({
            "id": entry.id,
            "name": entry.name,
            "description": entry.description,
            "guidance": entry.body,
        }))
    }
}
