//! Lightweight ComfyUI workflow JSON, PNG metadata, and custom-node directory sniffing.

use serde_json::Value;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_SNIFF_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_SNIFF_PNG_SCAN_BYTES: usize = 8 * 1024 * 1024;

/// Whether a parsed JSON value looks like a ComfyUI UI workflow (`nodes` + `links`/`last_node_id`/
/// `definitions.subgraphs`) or a ComfyUI API prompt (`{ "<id>": { "class_type": "...", "inputs": {...} } }`).
#[must_use]
pub fn is_comfyui_workflow_json(doc: &Value) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };

    // 1. UI / Graph Save Format
    if let Some(nodes) = obj.get("nodes").and_then(Value::as_array) {
        let has_graph_markers = obj.get("links").is_some_and(Value::is_array)
            || obj.contains_key("last_node_id")
            || obj.contains_key("last_link_id")
            || obj
                .get("definitions")
                .and_then(|d| d.get("subgraphs"))
                .is_some_and(Value::is_array);
        if has_graph_markers {
            let nodes_look_valid = nodes.is_empty()
                || nodes.iter().any(|n| {
                    n.is_object()
                        && (n.get("type").is_some_and(Value::is_string)
                            || n.get("id").is_some())
                });
            if nodes_look_valid {
                return true;
            }
        }
    }

    // 2. API / Prompt Format: top-level object mapping node IDs -> `{ class_type, inputs }`
    if obj.is_empty() {
        return false;
    }
    let mut node_entries = 0usize;
    for (k, v) in obj {
        if k.is_empty() {
            return false;
        }
        let Some(node) = v.as_object() else {
            return false;
        };
        if node.get("class_type").and_then(Value::as_str).is_some()
            && node.get("inputs").is_some_and(Value::is_object)
        {
            node_entries += 1;
        } else {
            return false;
        }
    }
    node_entries > 0
}

pub(super) fn is_comfyui_workflow_json_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if meta.len() == 0 || meta.len() > MAX_SNIFF_JSON_BYTES as u64 {
        return false;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(doc) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    is_comfyui_workflow_json(&doc)
}

/// Inspect PNG chunks (`tEXt`, `zTXt`, `iTXt`) for ComfyUI `workflow` or `prompt` keywords.
pub(super) fn has_comfyui_png_metadata_hint(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut header = [0u8; 8];
    if file.read_exact(&mut header).is_err() || &header != b"\x89PNG\r\n\x1a\n" {
        return false;
    }

    let mut total_read = 8usize;
    let mut len_buf = [0u8; 4];
    let mut kind_buf = [0u8; 4];
    while total_read < MAX_SNIFF_PNG_SCAN_BYTES {
        if file.read_exact(&mut len_buf).is_err() || file.read_exact(&mut kind_buf).is_err() {
            break;
        }
        total_read += 8;
        let len = u32::from_be_bytes(len_buf) as usize;
        if &kind_buf == b"IEND" {
            break;
        }
        if matches!(&kind_buf, b"tEXt" | b"zTXt" | b"iTXt") && len > 0 && len <= 16 * 1024 * 1024 {
            let prefix_len = len.min(16);
            let mut prefix = vec![0u8; prefix_len];
            if file.read_exact(&mut prefix).is_err() {
                break;
            }
            if prefix.starts_with(b"workflow\0") || prefix.starts_with(b"prompt\0") {
                return true;
            }
            let remaining = len - prefix_len + 4; // +4 CRC
            if skip_exact(&mut file, remaining).is_err() {
                break;
            }
            total_read = total_read.saturating_add(len + 4);
        } else {
            if len > 64 * 1024 * 1024 || skip_exact(&mut file, len + 4).is_err() {
                break;
            }
            total_read = total_read.saturating_add(len + 4);
        }
    }
    false
}

fn skip_exact(file: &mut File, n: usize) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Current(n as i64))?;
    Ok(())
}

pub(super) fn is_comfyui_dir(dir: &Path) -> bool {
    // 1. Custom node pack markers: `pyproject.toml` with `[tool.comfy]` or `__init__.py`
    //    exporting `NODE_CLASS_MAPPINGS`.
    if let Ok(pyproject) = std::fs::read_to_string(dir.join("pyproject.toml")) {
        if pyproject.contains("[tool.comfy]") {
            return true;
        }
    }
    if let Ok(init_py) = std::fs::read_to_string(dir.join("__init__.py")) {
        if init_py.contains("NODE_CLASS_MAPPINGS")
            || init_py.contains("NODE_DISPLAY_NAME_MAPPINGS")
            || init_py.contains("WEB_DIRECTORY")
        {
            return true;
        }
    }

    // 2. Directory containing ComfyUI workflow JSONs at root or under `workflows/`.
    for candidate_dir in [dir.to_path_buf(), dir.join("workflows")] {
        let Ok(entries) = std::fs::read_dir(&candidate_dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok).take(32) {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                && is_comfyui_workflow_json_file(&p)
            {
                return true;
            }
        }
    }
    false
}
