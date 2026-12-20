//! Phantom / injected / typosquat dependency analysis.

mod cloned;
mod context;
mod helpers;
mod injected;
mod trojan;
mod unreferenced;

use super::*;
use antibluff_core::{ExtractedArtifact, SuspiciousSlice};
use serde_json::Value;
use std::fs;

/// Detect phantom / newly-injected runtime dependencies in `package.json` that are never
/// imported or referenced anywhere in the package's source or distribution code
/// (a primary supply-chain attack vector when a maintainer account is compromised and
/// a malicious package is injected into `dependencies` without modifying `dist/`).
pub fn analyze_npm_phantom_dependencies(artifact: &ExtractedArtifact) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();

    // Locate the primary (root-most) package.json (not inside node_modules/). Manifests that live
    // in test fixtures, mocks, examples or docs (`mock/package.json`) describe sample projects,
    // not what `npm install` resolves for this package, so they are never candidates.
    let Some(pkg_json_file) = artifact
        .files
        .iter()
        .filter(|f| {
            let lower = f.relative_path.to_ascii_lowercase();
            f.relative_path.ends_with("package.json")
                && !f.relative_path.contains("/node_modules/")
                && !f.relative_path.starts_with("node_modules/")
                && !f.relative_path.contains("/sources/")
                && !f.relative_path.starts_with("sources/")
                && !lower.contains("/mock/")
                && !lower.contains("/mocks/")
                && !lower.contains("/__mocks__/")
                && !antibluff_core::classify_file_role(&f.relative_path, f.kind, true)
                    .is_non_delivery()
        })
        .min_by_key(|f| (f.relative_path.matches('/').count(), f.relative_path.len()))
    else {
        return out;
    };

    let Ok(pkg_json_raw) = fs::read_to_string(&pkg_json_file.absolute_path) else {
        return out;
    };
    let pkg_json_text = pkg_json_raw.trim_start_matches('\u{feff}');
    let Ok(pkg_doc) = serde_json::from_str::<Value>(pkg_json_text) else {
        return out;
    };

    // Skip VS Code `.vsix` extensions (`engines.vscode` or `extension/package.json`) because VS Code
    // never runs `npm install` on `dependencies` when installing a `.vsix` archive.
    if pkg_doc
        .get("engines")
        .and_then(|e| e.get("vscode"))
        .is_some()
        || pkg_json_file.relative_path.starts_with("extension/")
    {
        return out;
    }

    let Some(curr_deps) = pkg_doc.get("dependencies").and_then(Value::as_object) else {
        return out;
    };
    if curr_deps.is_empty() {
        return out;
    }

    let pkg_name_str = pkg_doc.get("name").and_then(Value::as_str).unwrap_or("");
    // Skip ESLint / Babel / Stylelint / TypeScript shareable config & preset packages where plugins
    // are referenced via string shorthand rather than `require(...)`
    if pkg_name_str.starts_with("eslint-config-")
        || pkg_name_str.contains("/eslint-config")
        || pkg_name_str.starts_with("babel-preset-")
        || pkg_name_str.contains("/babel-preset")
        || pkg_name_str.starts_with("stylelint-config-")
        || pkg_name_str.contains("/stylelint-config")
    {
        return out;
    }
    let pkg_scope = pkg_name_str
        .starts_with('@')
        .then(|| pkg_name_str.split('/').next())
        .flatten();
    let pkg_version = pkg_doc
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(&artifact.resolved_version);

    let ctx = context::build_scan_context(
        artifact,
        &pkg_doc,
        curr_deps,
        pkg_name_str,
        pkg_scope,
        pkg_version,
    );
    let dep_ctx = ctx.dep_ref_context(pkg_name_str, pkg_scope);

    if let Some(prev_set) = &ctx.prev_dep_names {
        injected::check_newly_injected_deps(
            curr_deps,
            prev_set,
            &ctx.prev_version_label,
            pkg_version,
            &pkg_json_file.relative_path,
            pkg_json_text,
            &dep_ctx,
            &mut out,
        );
    }

    injected::check_self_referential_dep(
        &pkg_doc,
        curr_deps,
        pkg_name_str,
        &pkg_json_file.relative_path,
        pkg_json_text,
        ctx.combined_code.len(),
        &mut out,
    );

    // When `main` / `module` is declared but absent from the tree, "0 imports of deps" is not
    // evidence of a hollow loader: there is no package code to import from.
    let code_entrypoint_missing =
        npm_declared_code_entrypoint_missing(&pkg_doc, &pkg_json_file.relative_path, artifact);
    let has_install_hook = npm_has_install_lifecycle_hook(&pkg_doc);

    if out.findings.is_empty() && ctx.total_non_type_deps > 0 && !code_entrypoint_missing {
        unreferenced::check_unreferenced_dep_ratios(
            artifact,
            &pkg_doc,
            curr_deps,
            pkg_name_str,
            pkg_version,
            &pkg_json_file.relative_path,
            pkg_json_text,
            has_install_hook,
            &ctx,
            &mut out,
        );
        cloned::check_cloned_repo_injected_dep(
            artifact,
            &pkg_doc,
            curr_deps,
            pkg_name_str,
            &pkg_json_file.relative_path,
            pkg_json_text,
            &ctx,
            &mut out,
        );
        trojan::check_trojan_and_typosquat_deps(
            artifact,
            curr_deps,
            pkg_name_str,
            &pkg_json_file.relative_path,
            pkg_json_text,
            &ctx,
            &mut out,
        );
        cloned::check_bidirectional_dep_swap(
            artifact,
            &pkg_doc,
            pkg_name_str,
            &pkg_json_file.relative_path,
            pkg_json_text,
            &ctx,
            &mut out,
        );
    }

    // Guarantee that any finding in `analyze_npm_phantom_dependencies` emits a `SuspiciousSlice`
    // with both `package.json` and the entrypoint code so Stage 4 (`antibluff-llm`) is never starved.
    if !out.findings.is_empty() && out.suspicious_slices.is_empty() {
        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("phantom-dep-slice-{}", pkg_json_file.relative_path),
            file_path: pkg_json_file.relative_path.clone(),
            language: "javascript".to_string(),
            trigger_reason: out.findings[0].title.clone(),
            sources: vec!["package.json#dependencies".to_string()],
            sinks: vec!["unreferenced_or_delegated_dependency".to_string()],
            start_line: 1,
            end_line: pkg_json_text.lines().count().max(1),
            code: format!(
                "// package.json ({}):\n{}\n\n// Package code preview:\n{}",
                pkg_json_file.relative_path,
                pkg_json_text,
                ctx.combined_code.chars().take(3500).collect::<String>()
            ),
        });
    }

    out
}
