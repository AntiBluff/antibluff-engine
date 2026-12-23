//! Relative-import verification and executable-statement counting.

use super::*;
use antibluff_core::{Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory};
use std::fs;

/// Verify relative module imports (`require('./...')`, `import ... from './...'`, and Python `from .mod import ...`)
/// across compact packages.
pub(super) fn verify_relative_module_imports(
    non_meta_files: &[&antibluff_core::ArtifactFile],
    py_module_files: &[&antibluff_core::ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    if non_meta_files.len() <= 8 {
        let (pkg_is_esm_module, pkg_has_zero_declared_deps) = non_meta_files
            .iter()
            .filter(|f| {
                f.relative_path.ends_with("package.json")
                    && !f.relative_path.contains("/node_modules/")
            })
            .min_by_key(|f| (f.relative_path.matches('/').count(), f.relative_path.len()))
            .and_then(|pf| fs::read_to_string(&pf.absolute_path).ok())
            .and_then(|txt| {
                serde_json::from_str::<serde_json::Value>(txt.trim_start_matches('\u{feff}')).ok()
            })
            .map(|doc| {
                let is_esm = doc.get("type").and_then(|v| v.as_str()) == Some("module");
                let has_any_dep = ["dependencies", "peerDependencies", "optionalDependencies"]
                    .iter()
                    .any(|k| {
                        doc.get(*k)
                            .and_then(|v| v.as_object())
                            .is_some_and(|m| !m.is_empty())
                    });
                (is_esm, !has_any_dep)
            })
            .unwrap_or((false, false));

        static JS_REL_SPEC_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let js_re = JS_REL_SPEC_RE.get_or_init(|| {
            regex::Regex::new(
                r#"(?m)^\s*(?:(?:const|let|var)\s+[^=]+=\s*)?(?:require\s*\(\s*['"]\./([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*)['"]\s*\)|(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]\.(?:\.)?/([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*)['"])"#,
            )
            .unwrap()
        });

        for jsf in non_meta_files.iter().filter(|f| {
            matches!(f.kind, FileKind::JavaScript | FileKind::TypeScript)
                && !f.relative_path.ends_with(".d.ts")
                && !f.relative_path.ends_with(".d.mts")
                && !f.relative_path.ends_with(".d.cts")
                && f.size_bytes <= 65_536
        }) {
            if let Ok(code) = fs::read_to_string(&jsf.absolute_path) {
                for caps in js_re.captures_iter(&code) {
                    let is_cjs_require = caps.get(1).is_some();
                    let rel_target = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    if rel_target.is_empty() {
                        continue;
                    }
                    let stem = rel_target
                        .strip_suffix(".js")
                        .or_else(|| rel_target.strip_suffix(".mjs"))
                        .or_else(|| rel_target.strip_suffix(".cjs"))
                        .unwrap_or(rel_target);
                    let exists = non_meta_files.iter().any(|f| {
                        f.relative_path.ends_with(rel_target)
                            || f.relative_path.ends_with(stem)
                            || f.relative_path.ends_with(&format!("{}.js", stem))
                            || f.relative_path.ends_with(&format!("{}.mjs", stem))
                            || f.relative_path.ends_with(&format!("{}.cjs", stem))
                            || f.relative_path.ends_with(&format!("{}.ts", stem))
                            || f.relative_path.ends_with(&format!("{}.json", stem))
                            || f.relative_path.ends_with(&format!("{}/index.js", stem))
                            || f.relative_path.ends_with(&format!("{}/index.ts", stem))
                    });
                    if !exists {
                        let esm_cjs_mismatch = pkg_is_esm_module
                            && is_cjs_require
                            && jsf.relative_path.ends_with(".js");
                        let requires_undeclared_ext_pkgs = pkg_has_zero_declared_deps
                            && extract_imported_npm_packages(&code)
                                .iter()
                                .any(|p| !is_node_builtin_module(p));
                        let sev = if esm_cjs_mismatch || requires_undeclared_ext_pkgs {
                            Severity::High
                        } else {
                            Severity::Medium
                        };
                        out.findings.push(Finding {
                            rule_id: "MANIFEST-BROKEN-IMPORT-001".to_string(),
                            title: format!(
                                "Broken Relative Module Import in Package ('./{}')",
                                rel_target
                            ),
                            description: format!(
                                "File '{}' imports relative module './{}', which does not exist anywhere in the package archive.",
                                jsf.relative_path, rel_target
                            ),
                            severity: sev,
                            confidence: Confidence::Medium,
                            category: ThreatCategory::InstallHookExecution,
                            engine: DetectionEngine::ManifestAudit,
                            file_path: Some(jsf.relative_path.clone()),
                            file_kind: None,
                            start_line: find_line_number(&code, rel_target).or(Some(1)),
                            end_line: find_line_number(&code, rel_target).or(Some(1)),
                            evidence_snippet: Some(code.trim().chars().take(220).collect()),
                            cve_ids: vec![],
                            cwe_ids: vec!["CWE-829".to_string()],
                            remediation: Some(
                                "Do not install incomplete or hollowed stub packages with broken local module imports."
                                    .to_string(),
                            ),
                        });
                        break;
                    }
                }
            }
        }
    }

    let py_bytes: u64 = py_module_files.iter().map(|f| f.size_bytes).sum();
    if out.findings.is_empty()
        && !py_module_files.is_empty()
        && py_module_files.len() <= 6
        && py_bytes <= 1024
    {
        static PY_REL_IMPORT_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let rel_re = PY_REL_IMPORT_RE.get_or_init(|| {
            regex::Regex::new(r"(?m)^\s*from\s+\.([a-zA-Z_][a-zA-Z0-9_]*)\s+import\b").unwrap()
        });

        for pyf in py_module_files {
            if let Ok(code) = fs::read_to_string(&pyf.absolute_path) {
                for caps in rel_re.captures_iter(&code) {
                    let target_mod = &caps[1];
                    let target_py = format!("{}.py", target_mod);
                    let target_init = format!("{}/__init__.py", target_mod);
                    let exists = non_meta_files.iter().any(|f| {
                        f.relative_path.ends_with(&target_py)
                            || f.relative_path.ends_with(&target_init)
                            || (f.relative_path.contains(target_mod)
                                && (f.relative_path.ends_with(".pyd")
                                    || f.relative_path.ends_with(".so")
                                    || f.relative_path.ends_with(".dll")
                                    || f.relative_path.ends_with(".dylib")))
                    });
                    if !exists {
                        out.findings.push(Finding {
                            rule_id: "MANIFEST-BROKEN-IMPORT-001".to_string(),
                            title: format!(
                                "Broken Relative Module Import in Stub Package ('from .{} import ...')",
                                target_mod
                            ),
                            description: format!(
                                "Python file '{}' imports relative module '.{}', which does not exist anywhere in the package archive.",
                                pyf.relative_path, target_mod
                            ),
                            severity: Severity::Medium,
                            confidence: Confidence::Medium,
                            category: ThreatCategory::InstallHookExecution,
                            engine: DetectionEngine::ManifestAudit,
                            file_path: Some(pyf.relative_path.clone()),
                            file_kind: None,
                            start_line: Some(1),
                            end_line: Some(code.lines().count().max(1)),
                            evidence_snippet: Some(code.trim().chars().take(220).collect()),
                            cve_ids: vec![],
                            cwe_ids: vec!["CWE-829".to_string()],
                            remediation: Some(
                                "Do not install broken stub packages with missing relative module imports."
                                    .to_string(),
                            ),
                        });
                        break;
                    }
                }
            }
        }
    }
}

/// Count non-boilerplate executable statements in a source file and determine whether
/// the file is a trivial stub (only comments, module-export wrappers, `print`/`console.log`,
/// `warnings.warn`, constant `return "..."`, or a single pass-through `import`).
pub(super) fn count_executable_statements(code: &str, _kind: FileKind) -> (usize, bool) {
    let mut in_block_comment = false;
    let mut in_py_docstring = false;
    let mut exec_stmts = Vec::new();

    for raw_line in code.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if in_block_comment {
            if line.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if line.starts_with("/*") {
            if !line.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if in_py_docstring {
            if line.contains("\"\"\"") || line.contains("'''") {
                in_py_docstring = false;
            }
            continue;
        }
        if line.starts_with("\"\"\"") || line.starts_with("'''") {
            let delim = if line.starts_with("\"\"\"") {
                "\"\"\""
            } else {
                "'''"
            };
            if line.matches(delim).count() == 1 {
                in_py_docstring = true;
            }
            continue;
        }
        if line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        // Ignore pure module-system boilerplate lines
        if line == "\"use strict\";"
            || line == "'use strict';"
            || line == "export {};"
            || line.starts_with("Object.defineProperty(exports")
            || line.starts_with("(() => {\"use strict\";var e,r={};")
            || line.starts_with("(()=>{") && line.contains("module.exports=r})()")
            || line == "}"
            || line == "};"
            || line == ")"
            || line == ");"
        {
            continue;
        }
        exec_stmts.push(line);
    }

    if exec_stmts.is_empty() {
        return (0, true);
    }

    let is_trivial = exec_stmts.len() <= 4
        && exec_stmts.iter().all(|s| {
            s.starts_with("print(")
                || s.starts_with("print ")
                || s.starts_with("console.log(")
                || s.starts_with("warnings.warn(")
                || s.starts_with("def ")
                || s.starts_with("function ")
                || s.starts_with("if __name__")
                || *s == "main()"
                || s.starts_with("__version__")
                || s.starts_with("return \"")
                || s.starts_with("return '")
                || s.starts_with("module.exports")
                || s.starts_with("exports.")
                || s.starts_with("import ")
                || s.starts_with("from ")
                || *s == "pass"
        });

    (exec_stmts.len(), is_trivial)
}
