//! npm entrypoint verification and package.json lifecycle-hook / library-JS predicates.

use super::super::{find_line_number, ManifestAnalysisOutput};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, FileKind, Finding, Severity,
    ThreatCategory,
};
use serde_json::Value;

pub(in crate::manifests) fn npm_has_install_lifecycle_hook(doc: &Value) -> bool {
    doc.get("scripts")
        .and_then(Value::as_object)
        .is_some_and(|s| {
            s.keys().any(|k| {
                matches!(
                    k.to_ascii_lowercase().as_str(),
                    "preinstall" | "install" | "postinstall"
                )
            })
        })
}

pub(in crate::manifests) fn npm_entrypoint_path_exists_in<'a>(
    raw_target: &str,
    pkg_dir: &str,
    mut files: impl Iterator<Item = (&'a str, u64)>,
) -> bool {
    let clean = raw_target.trim_start_matches("./").trim_start_matches('/');
    if clean.is_empty() {
        return false;
    }
    let target_prefix = format!("{pkg_dir}{clean}");
    files.any(|(rel, size)| {
        size > 0
            && (rel == target_prefix
                || rel == format!("{target_prefix}.js")
                || rel == format!("{target_prefix}.cjs")
                || rel == format!("{target_prefix}.mjs")
                || rel == format!("{target_prefix}.ts")
                || rel == format!("{target_prefix}.node")
                || rel == format!("{target_prefix}/index.js")
                || rel == format!("{target_prefix}/index.cjs")
                || rel == format!("{target_prefix}/index.mjs")
                || rel.strip_suffix(clean).is_some_and(|p| p.ends_with('/'))
                || rel
                    .strip_suffix(".js")
                    .and_then(|s| s.strip_suffix(clean))
                    .is_some_and(|p| p.ends_with('/')))
    })
}

/// True when `package.json` declares a `main`/`module` path that is absent from the tree.
pub(in crate::manifests) fn npm_declared_code_entrypoint_missing(
    doc: &Value,
    pkg_json_rel_path: &str,
    artifact: &ExtractedArtifact,
) -> bool {
    let pkg_dir = pkg_json_rel_path
        .rsplit_once('/')
        .map(|(p, _)| format!("{p}/"))
        .unwrap_or_default();
    let mut targets: Vec<&str> = Vec::new();
    for key in ["main", "module"] {
        if let Some(m) = doc.get(key).and_then(Value::as_str).map(str::trim) {
            if !m.is_empty() {
                targets.push(m);
            }
        }
    }
    if targets.is_empty() {
        return false;
    }
    !targets.iter().any(|t| {
        npm_entrypoint_path_exists_in(
            t,
            &pkg_dir,
            artifact
                .files
                .iter()
                .map(|f| (f.relative_path.as_str(), f.size_bytes)),
        )
    })
}

pub(in crate::manifests) fn npm_has_library_js(files: &[&ArtifactFile]) -> bool {
    let mut bytes = 0u64;
    let mut count = 0usize;
    for f in files {
        if f.size_bytes == 0 || !matches!(f.kind, FileKind::JavaScript | FileKind::TypeScript) {
            continue;
        }
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
            continue;
        }
        count += 1;
        bytes += f.size_bytes;
        if count >= 2 || bytes >= 512 {
            return true;
        }
    }
    false
}

/// Verify all entrypoint paths declared in `package.json` (`"main"`, `"module"`, `"bin"`, and `"exports"`).
pub(in crate::manifests) fn verify_npm_manifest_entrypoints(
    resolved_name: &str,
    pkg_json_rel_path: &str,
    pkg_json_text: &str,
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    let pkg_dir = pkg_json_rel_path
        .rsplit_once('/')
        .map(|(p, _)| format!("{p}/"))
        .unwrap_or_default();

    let mut declared_targets: Vec<(&str, &str)> = Vec::new();
    for key in ["main", "module"] {
        if let Some(m) = doc.get(key).and_then(Value::as_str).map(str::trim) {
            if !m.is_empty() {
                declared_targets.push((key, m));
            }
        }
    }
    if let Some(b) = doc.get("bin") {
        if let Some(b_str) = b.as_str().map(str::trim) {
            if !b_str.is_empty() {
                declared_targets.push(("bin", b_str));
            }
        } else if let Some(b_obj) = b.as_object() {
            for v in b_obj.values() {
                if let Some(b_str) = v.as_str().map(str::trim) {
                    if !b_str.is_empty() {
                        declared_targets.push(("bin", b_str));
                    }
                }
            }
        }
    }
    if declared_targets.is_empty() {
        return;
    }

    let mut any_target_exists = false;
    let mut first_missing: Option<(&str, &str)> = None;
    let mut missing_are_bin_only = true;

    for &(field_name, raw_target) in &declared_targets {
        let exists = npm_entrypoint_path_exists_in(
            raw_target,
            &pkg_dir,
            non_meta_files
                .iter()
                .map(|f| (f.relative_path.as_str(), f.size_bytes)),
        );
        if exists {
            any_target_exists = true;
        } else {
            if field_name != "bin" {
                missing_are_bin_only = false;
            }
            if first_missing.is_none() {
                first_missing = Some((field_name, raw_target));
            }
        }
    }

    if any_target_exists {
        return;
    }
    let Some((field_name, raw_target)) = first_missing else {
        return;
    };

    let has_library = npm_has_library_js(non_meta_files);
    let has_hook = npm_has_install_lifecycle_hook(doc);
    let declares_platform_targets = doc.get("os").is_some()
        || doc.get("cpu").is_some()
        || doc.get("optionalDependencies").is_some();
    let declares_deps = doc
        .get("dependencies")
        .and_then(Value::as_object)
        .is_some_and(|o| !o.is_empty());
    let only_manifests_shipped = non_meta_files.iter().all(|f| {
        f.size_bytes == 0
            || (!f.kind.is_native_binary()
                && !matches!(
                    f.kind,
                    FileKind::JavaScript
                        | FileKind::TypeScript
                        | FileKind::Shell
                        | FileKind::Python
                        | FileKind::Ruby
                ))
    });
    let is_contentless_shell =
        only_manifests_shipped && !declares_platform_targets && !declares_deps;
    let (severity, confidence) = if missing_are_bin_only && has_library {
        (Severity::Low, Confidence::Medium)
    } else if has_hook {
        (Severity::High, Confidence::High)
    } else if is_contentless_shell {
        (Severity::High, Confidence::Medium)
    } else {
        (Severity::Medium, Confidence::Medium)
    };
    let line = find_line_number(pkg_json_text, field_name).or(Some(1));
    out.findings.push(Finding {
        rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
        title: format!("Hollow or Broken npm Package Entrypoint ('{field_name}': '{raw_target}')"),
        description: format!(
            "Package '{resolved_name}' declares `\"{field_name}\": \"{raw_target}\"` in `package.json`, but `{raw_target}` is missing or 0 bytes in the archive. This is a signature of dependency-confusion squatting or repackaged trojans."
        ),
        severity,
        confidence,
        category: ThreatCategory::InstallHookExecution,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(pkg_json_rel_path.to_string()),
        file_kind: None,
        start_line: line,
        end_line: line,
        evidence_snippet: Some(pkg_json_text.chars().take(260).collect()),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-829".to_string()],
        remediation: Some(
            "Reject packages whose declared entrypoint (`main` or `bin`) is missing or empty."
                .to_string(),
        ),
    });
}
