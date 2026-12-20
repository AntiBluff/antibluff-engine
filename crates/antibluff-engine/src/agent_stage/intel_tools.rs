//! Deterministic intelligence tools on `ArtifactToolset`.

use super::ioc_tools::{is_platform_companion_name, AGENT_TEXT_SCAN_MAX_BYTES};
use super::toolset::ArtifactToolset;
use antibluff_core::ThreatCategory;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;

const MAX_STATIC_DETAILS: usize = 30;
const MAX_SLICES_DETAILS: usize = 12;
const MAX_DEPENDENCIES_LISTED: usize = 100;
const MAX_REFERENCED_BY: usize = 20;
const NON_REGISTRY_PREFIXES: &[&str] = &["http://", "https://", "git+", "github:", "file:"];

fn import_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?:require\s*\(\s*['"]([^'"]+)['"]\s*\)|import\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\)|^\s*(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+)))"#,
        )
        .expect("valid import regex")
    })
}

fn opt_str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

impl ArtifactToolset {
    pub(super) fn tool_get_static_details(&self, args: &Value) -> Result<Value, String> {
        let path_filter = opt_str_arg(args, "file_path");
        let rule_filter = opt_str_arg(args, "rule_id");

        let findings: Vec<Value> = self
            .static_findings
            .iter()
            .filter(|f| f.category != ThreatCategory::KnownCve)
            .filter(|f| path_filter.is_none_or(|p| f.file_path.as_deref() == Some(p)))
            .filter(|f| rule_filter.is_none_or(|r| f.rule_id.eq_ignore_ascii_case(r)))
            .take(MAX_STATIC_DETAILS)
            .map(|f| {
                json!({
                    "rule_id": f.rule_id,
                    "severity": f.severity.to_string(),
                    "confidence": f.confidence.to_string(),
                    "category": format!("{:?}", f.category),
                    "engine": format!("{:?}", f.engine),
                    "file_path": f.file_path,
                    "start_line": f.start_line,
                    "end_line": f.end_line,
                    "title": f.title,
                    "description": f.description.chars().take(600).collect::<String>(),
                    "evidence_snippet": f.evidence_snippet.as_deref().map(|s| s.chars().take(400).collect::<String>()),
                })
            })
            .collect();

        let slices: Vec<Value> = self
            .suspicious_slices
            .iter()
            .filter(|s| path_filter.is_none_or(|p| s.file_path == p))
            .take(MAX_SLICES_DETAILS)
            .map(|s| {
                json!({
                    "file_path": s.file_path,
                    "start_line": s.start_line,
                    "end_line": s.end_line,
                    "trigger_reason": s.trigger_reason,
                    "sources": s.sources,
                    "sinks": s.sinks,
                    "code_preview": s.code.chars().take(1_200).collect::<String>(),
                })
            })
            .collect();

        Ok(json!({ "findings": findings, "slices": slices }))
    }

    pub(super) fn tool_inspect_dependencies(&self, _args: &Value) -> Result<Value, String> {
        let pkg_name = self.artifact.resolved_name.to_ascii_lowercase();
        let mut deps = Vec::with_capacity(self.artifact.dependencies.len());
        let mut optional_platform_binaries = Vec::new();
        let mut self_refs = Vec::new();
        let mut non_registry_specs = Vec::new();

        for dep in &self.artifact.dependencies {
            let name_lower = dep.name.to_ascii_lowercase();
            let ver = dep.version_req.as_str();
            if name_lower == pkg_name {
                self_refs.push(format!("{}@{ver}", dep.name));
            }
            if NON_REGISTRY_PREFIXES.iter().any(|p| ver.starts_with(p)) {
                non_registry_specs.push(format!("{} -> {ver}", dep.name));
            }
            if is_platform_companion_name(&dep.name) {
                optional_platform_binaries.push(format!("{}@{ver}", dep.name));
            }
            deps.push(json!({
                "name": dep.name,
                "version_req": dep.version_req,
                "ecosystem": dep.ecosystem.to_string(),
            }));
        }

        Ok(json!({
            "package": format!("{}@{}", self.artifact.resolved_name, self.artifact.resolved_version),
            "dependency_count": deps.len(),
            "dependencies": deps.into_iter().take(MAX_DEPENDENCIES_LISTED).collect::<Vec<_>>(),
            "circular_self_dependencies": self_refs,
            "non_registry_dependencies": non_registry_specs,
            "platform_binary_companions": optional_platform_binaries,
        }))
    }

    pub(super) fn tool_inspect_startup_hooks(&self, _args: &Value) -> Result<Value, String> {
        let mut hooks: Vec<Value> = Vec::new();
        for file in &self.artifact.files {
            if file.relative_path.contains("node_modules/")
                || file.size_bytes > AGENT_TEXT_SCAN_MAX_BYTES
            {
                continue;
            }
            let lower = file.relative_path.to_ascii_lowercase();
            if lower.ends_with(".pth") {
                if let Ok(raw) = std::fs::read_to_string(&file.absolute_path) {
                    hooks.push(json!({
                        "kind": "python_pth_autoexec",
                        "file": file.relative_path,
                        "content": raw.chars().take(800).collect::<String>(),
                    }));
                }
            } else if lower == "package.json" || lower.ends_with("/package.json") {
                inspect_package_json_hooks(file, &mut hooks);
            } else if lower == "setup.py" || lower.ends_with("/setup.py") {
                if let Ok(raw) = std::fs::read_to_string(&file.absolute_path) {
                    hooks.push(json!({
                        "kind": "python_setup_py",
                        "file": file.relative_path,
                        "has_cmdclass": raw.contains("cmdclass"),
                        "size_bytes": file.size_bytes,
                    }));
                }
            }
        }
        Ok(json!({ "hook_count": hooks.len(), "hooks": hooks }))
    }

    pub(super) fn tool_trace_imports_and_calls(&self, args: &Value) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "trace_imports_and_calls needs a `path`".to_string())?;
        let file = self.resolve_file(path)?;
        if Self::is_binary_kind(file.kind) {
            return Err(format!("`{}` is a binary file", file.relative_path));
        }
        if file.size_bytes > AGENT_TEXT_SCAN_MAX_BYTES {
            return Err(format!(
                "`{}` is {} bytes; `trace_imports_and_calls` is capped at 16 MB",
                file.relative_path, file.size_bytes
            ));
        }
        let bytes = std::fs::read(&file.absolute_path)
            .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
        let text = String::from_utf8_lossy(&bytes);
        let mut imports: BTreeSet<String> = BTreeSet::new();
        for line in text.lines() {
            for caps in import_regex().captures_iter(line) {
                for idx in 1..=5 {
                    if let Some(m) = caps.get(idx) {
                        imports.insert(m.as_str().to_string());
                    }
                }
            }
        }
        let stem = std::path::Path::new(&file.relative_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let mut referenced_by: Vec<String> = Vec::new();
        if !stem.is_empty() && stem != "index" && stem != "__init__" {
            for other in &self.artifact.files {
                if other.relative_path == file.relative_path
                    || Self::is_binary_kind(other.kind)
                    || other.size_bytes > AGENT_TEXT_SCAN_MAX_BYTES
                    || other.relative_path.contains("node_modules/")
                {
                    continue;
                }
                if let Ok(other_bytes) = std::fs::read(&other.absolute_path) {
                    if String::from_utf8_lossy(&other_bytes).contains(stem) {
                        referenced_by.push(other.relative_path.clone());
                        if referenced_by.len() >= MAX_REFERENCED_BY {
                            break;
                        }
                    }
                }
            }
        }
        Ok(json!({
            "path": file.relative_path,
            "imports": imports.into_iter().collect::<Vec<_>>(),
            "referenced_by": referenced_by,
        }))
    }
}

const NPM_LIFECYCLE_HOOKS: &[&str] = &[
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepack",
    "postpack",
    "prepublish",
];

fn inspect_package_json_hooks(file: &antibluff_core::ArtifactFile, hooks: &mut Vec<Value>) {
    let Ok(raw) = std::fs::read_to_string(&file.absolute_path) else {
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    if let Some(scripts) = doc.get("scripts").and_then(Value::as_object) {
        let lifecycle: serde_json::Map<String, Value> = scripts
            .iter()
            .filter(|(k, _)| NPM_LIFECYCLE_HOOKS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !lifecycle.is_empty() {
            hooks.push(json!({
                "kind": "npm_lifecycle_scripts",
                "file": file.relative_path,
                "scripts": lifecycle,
            }));
        }
    }
    if let Some(events) = doc.get("activationEvents") {
        hooks.push(json!({
            "kind": "vscode_activation_events",
            "file": file.relative_path,
            "activationEvents": events,
        }));
    }
}
