//! Manifest-derived lifecycle hook script resolution and HTML delivery path detection.

use antibluff_core::{ExtractedArtifact, FileRole};
use std::collections::BTreeSet;
use std::fs;

/// Resolve the script files referenced by npm lifecycle hooks in any non-vendored `package.json`
/// (`"postinstall": "node scripts/setup.js"`) to artifact relative paths.
pub fn collect_lifecycle_hook_script_paths(artifact: &ExtractedArtifact) -> BTreeSet<String> {
    const HOOKS: &[&str] = &[
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "prepublish",
        "preuninstall",
        "uninstall",
        "postuninstall",
    ];
    let mut resolved = BTreeSet::new();
    for manifest in artifact.files.iter().filter(|f| {
        f.relative_path.ends_with("package.json")
            && !f.relative_path.contains("node_modules/")
            && !f.relative_path.contains("/test/")
            && !f.relative_path.contains("/tests/")
    }) {
        let Ok(text) = fs::read_to_string(&manifest.absolute_path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let Some(scripts) = json.get("scripts").and_then(|v| v.as_object()) else {
            continue;
        };
        let manifest_dir = manifest
            .relative_path
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or("");
        for hook in HOOKS {
            let Some(cmd) = scripts.get(*hook).and_then(|v| v.as_str()) else {
                continue;
            };
            for token in cmd.split(|c: char| c.is_whitespace() || c == '&' || c == '|' || c == ';')
            {
                let tok = token
                    .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '(' | ')'))
                    .trim_start_matches("./");
                if tok.is_empty() || tok.starts_with('-') {
                    continue;
                }
                let looks_like_script = tok.ends_with(".js")
                    || tok.ends_with(".cjs")
                    || tok.ends_with(".mjs")
                    || tok.ends_with(".ts")
                    || tok.ends_with(".sh")
                    || tok.ends_with(".py");
                if !looks_like_script {
                    continue;
                }
                let joined = if manifest_dir.is_empty() {
                    tok.to_string()
                } else {
                    format!("{}/{}", manifest_dir, tok)
                };
                let suffix = format!("/{}", tok);
                for f in &artifact.files {
                    if f.relative_path == joined || f.relative_path.ends_with(&suffix) {
                        resolved.insert(f.relative_path.clone());
                    }
                }
            }
        }
    }
    resolved
}

/// HTML files that ARE the package's delivery rather than demo or documentation pages.
///
/// A package's inline `<script>` findings are blanket-capped like other non-delivery roles,
/// because demo pages (`index.html` with analytics) are not what a package consumer executes.
/// The cap is wrong in two shapes: the manifest *declares* the HTML as its entrypoint
/// (`"main": "index.html"` — the HTML is what runs), or the package ships no other primary
/// runtime code (the HTML is the whole deliverable). In both shapes the inline scripts are the
/// delivery path and run at full grade.
///
/// Everything else keeps the demo-page cap: docs/example/test directory HTML (role-classified
/// against `has_primary_runtime_code = true`, so directory knowledge applies), and any HTML in
/// a package that also ships real code.
pub fn html_delivery_paths(artifact: &ExtractedArtifact) -> BTreeSet<String> {
    let mut declared = BTreeSet::new();
    for manifest in artifact.files.iter().filter(|f| {
        f.relative_path.ends_with("package.json")
            && !f.relative_path.contains("node_modules/")
            && !f.relative_path.contains("/test/")
            && !f.relative_path.contains("/tests/")
    }) {
        let Ok(text) = fs::read_to_string(&manifest.absolute_path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let manifest_dir = manifest
            .relative_path
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or("");
        let mut candidates: Vec<&str> = Vec::new();
        if let Some(main) = json.get("main").and_then(|v| v.as_str()) {
            candidates.push(main);
        }
        match json.get("bin") {
            Some(serde_json::Value::String(bin)) => candidates.push(bin.as_str()),
            Some(serde_json::Value::Object(bins)) => {
                for v in bins.values() {
                    if let Some(s) = v.as_str() {
                        candidates.push(s);
                    }
                }
            }
            _ => {}
        }
        for raw in candidates {
            let tok = raw.trim().trim_start_matches("./");
            let lower = tok.to_ascii_lowercase();
            if !(lower.ends_with(".html") || lower.ends_with(".htm")) {
                continue;
            }
            let joined = if manifest_dir.is_empty() {
                tok.to_string()
            } else {
                format!("{}/{}", manifest_dir, tok)
            };
            let suffix = format!("/{}", tok);
            for f in &artifact.files {
                if f.relative_path == joined
                    || f.relative_path.ends_with(&suffix)
                    || f.relative_path == tok
                {
                    declared.insert(f.relative_path.clone());
                }
            }
        }
    }
    if !declared.is_empty() {
        return declared;
    }
    // No declared HTML entrypoint: HTML is still the whole deliverable when the package ships
    // no other primary executable file (code, hook, or native binary). An HTML file never
    // counts as that "other" code — it cannot compete with itself.
    let has_primary_code = artifact.files.iter().any(|f| {
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.ends_with(".html") || lower.ends_with(".htm") {
            return false;
        }
        matches!(
            antibluff_core::classify_file_role(&f.relative_path, f.kind, true),
            FileRole::InstallHook | FileRole::RuntimeCode | FileRole::NativeBinary
        )
    });
    if has_primary_code {
        return declared;
    }
    for f in &artifact.files {
        let lower = f.relative_path.to_ascii_lowercase();
        if (lower.ends_with(".html") || lower.ends_with(".htm"))
            && antibluff_core::classify_file_role(&f.relative_path, f.kind, true)
                == FileRole::RuntimeCode
        {
            declared.insert(f.relative_path.clone());
        }
    }
    declared
}
