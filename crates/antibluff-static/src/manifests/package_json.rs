//! `analyze_package_json`: per-file npm manifest rules (hooks, URL deps, entrypoints).

mod deps;
mod hook_classify;
mod hooks;
mod metadata;

use super::ManifestAnalysisOutput;
use serde_json::Value;

pub fn analyze_package_json(relative_path: &str, text: &str) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    let clean_text = text.trim_start_matches('\u{feff}');
    let Ok(doc) = serde_json::from_str::<Value>(clean_text) else {
        return out;
    };

    let is_vscode_ext = doc.get("engines").and_then(|e| e.get("vscode")).is_some()
        || relative_path.starts_with("extension/");

    metadata::inspect_metadata_fields(relative_path, text, clean_text, &doc, &mut out);
    hooks::inspect_lifecycle_hooks(
        relative_path,
        text,
        clean_text,
        &doc,
        is_vscode_ext,
        &mut out,
    );

    // Check runtime dependencies for direct HTTP/Git URLs (excluding devDependencies and .vsix
    // extensions where npm install is not run)
    if !is_vscode_ext {
        deps::inspect_runtime_dependencies(relative_path, text, &doc, &mut out);
    }

    out
}
