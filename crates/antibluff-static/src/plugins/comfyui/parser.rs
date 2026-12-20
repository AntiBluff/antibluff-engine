//! Parser for ComfyUI UI workflow JSON (`nodes`/`links`/`definitions.subgraphs`)
//! and ComfyUI API prompt JSON (`class_type`/`inputs`).

use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub(super) struct NodeParam {
    pub(super) key: String,
    pub(super) value: String,
}

#[derive(Debug, Clone)]
pub(super) struct WorkflowNode {
    pub(super) id: String,
    pub(super) node_type: String,
    pub(super) title: Option<String>,
    pub(super) cnr_id: Option<String>,
    pub(super) aux_id: Option<String>,
    pub(super) ver: Option<String>,
    pub(super) is_muted_or_bypassed: bool,
    pub(super) params: Vec<NodeParam>,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedWorkflow {
    pub(super) format: &'static str,
    pub(super) nodes: Vec<WorkflowNode>,
    pub(super) extra_node_versions: Vec<(String, String)>,
}

pub(super) fn parse_workflow_json(doc: &Value) -> Option<ParsedWorkflow> {
    if !antibluff_core::is_comfyui_workflow_json(doc) {
        return None;
    }
    let obj = doc.as_object()?;

    if obj.get("nodes").is_some_and(Value::is_array) {
        let mut nodes = Vec::new();
        collect_ui_nodes_from_graph(obj, &mut nodes);
        if let Some(subgraphs) = obj
            .get("definitions")
            .and_then(|d| d.get("subgraphs"))
            .and_then(Value::as_array)
        {
            for sg in subgraphs {
                if let Some(sg_obj) = sg.as_object() {
                    collect_ui_nodes_from_graph(sg_obj, &mut nodes);
                }
            }
        }
        let mut extra_node_versions = Vec::new();
        if let Some(nv) = obj
            .get("extra")
            .and_then(|e| e.get("node_versions"))
            .and_then(Value::as_object)
        {
            for (k, v) in nv {
                if let Some(s) = v.as_str() {
                    extra_node_versions.push((k.clone(), s.to_string()));
                }
            }
        }
        return Some(ParsedWorkflow {
            format: "ui",
            nodes,
            extra_node_versions,
        });
    }

    // API prompt format
    let mut nodes = Vec::new();
    for (id, node_val) in obj {
        let Some(node_obj) = node_val.as_object() else {
            continue;
        };
        let Some(class_type) = node_obj.get("class_type").and_then(Value::as_str) else {
            continue;
        };
        let title = node_obj
            .get("_meta")
            .and_then(|m| m.get("title"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut params = Vec::new();
        if let Some(inputs) = node_obj.get("inputs").and_then(Value::as_object) {
            for (k, v) in inputs {
                if is_api_link_ref(v) {
                    continue;
                }
                collect_string_params(k, v, &mut params, 0);
            }
        }
        nodes.push(WorkflowNode {
            id: id.clone(),
            node_type: class_type.to_string(),
            title,
            cnr_id: None,
            aux_id: None,
            ver: None,
            is_muted_or_bypassed: false,
            params,
        });
    }
    Some(ParsedWorkflow {
        format: "api",
        nodes,
        extra_node_versions: Vec::new(),
    })
}

fn collect_ui_nodes_from_graph(graph: &Map<String, Value>, out: &mut Vec<WorkflowNode>) {
    let Some(arr) = graph.get("nodes").and_then(Value::as_array) else {
        return;
    };
    for node_val in arr {
        let Some(node_obj) = node_val.as_object() else {
            continue;
        };
        let id = match node_obj.get("id") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) => s.clone(),
            _ => "?".to_string(),
        };
        let props = node_obj.get("properties").and_then(Value::as_object);
        let node_type = node_obj
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| {
                props
                    .and_then(|p| p.get("Node name for S&R"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("")
            .to_string();
        let title = node_obj
            .get("title")
            .and_then(Value::as_str)
            .map(str::to_string);
        let cnr_id = props
            .and_then(|p| p.get("cnr_id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let aux_id = props
            .and_then(|p| p.get("aux_id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let ver = props
            .and_then(|p| p.get("ver"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mode = node_obj.get("mode").and_then(Value::as_i64).unwrap_or(0);
        let is_muted_or_bypassed = mode == 2 || mode == 4;

        let widget_names: Vec<String> = node_obj
            .get("inputs")
            .and_then(Value::as_array)
            .map(|inputs| {
                inputs
                    .iter()
                    .filter_map(|inp| {
                        let w = inp.get("widget")?;
                        w.get("name")
                            .or_else(|| inp.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut params = Vec::new();
        match node_obj.get("widgets_values") {
            Some(Value::Array(arr)) => {
                for (idx, val) in arr.iter().enumerate() {
                    let key_hint = widget_names
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| format!("widget[{idx}]"));
                    collect_string_params(&key_hint, val, &mut params, 0);
                }
            }
            Some(Value::Object(map)) => {
                for (k, val) in map {
                    collect_string_params(k, val, &mut params, 0);
                }
            }
            _ => {}
        }

        out.push(WorkflowNode {
            id,
            node_type,
            title,
            cnr_id,
            aux_id,
            ver,
            is_muted_or_bypassed,
            params,
        });
    }
}

fn is_api_link_ref(val: &Value) -> bool {
    let Some(arr) = val.as_array() else {
        return false;
    };
    arr.len() == 2
        && (arr[0].is_string() || arr[0].is_number())
        && arr[1].is_u64()
}

fn collect_string_params(key: &str, val: &Value, out: &mut Vec<NodeParam>, depth: usize) {
    if depth > 6 || out.len() >= 256 {
        return;
    }
    match val {
        Value::String(s) => {
            if !s.is_empty() {
                out.push(NodeParam {
                    key: key.to_string(),
                    value: s.clone(),
                });
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                collect_string_params(&format!("{key}[{i}]"), item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, item) in map {
                collect_string_params(&format!("{key}.{k}"), item, out, depth + 1);
            }
        }
        _ => {}
    }
}
