//! PyPI wheel/sdist hollow-archive checks and `entry_points.txt` target verification.

use super::super::ManifestAnalysisOutput;
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use std::fs;

pub(super) fn inspect_pypi_wheel_and_entrypoints(
    artifact: &ExtractedArtifact,
    non_meta_files: &[&ArtifactFile],
    py_module_files: &[&ArtifactFile],
    py_module_nonempty_bytes: u64,
    code_or_bin_count: usize,
    out: &mut ManifestAnalysisOutput,
) {
    let py_module_count = py_module_files.len();
    let mut declared_pypi_reqs: Vec<String> = Vec::new();
    let has_pyi_stubs = non_meta_files
        .iter()
        .any(|f| f.relative_path.ends_with(".pyi") && f.size_bytes > 0);

    if let Some(wheel_or_pkg_meta) = non_meta_files.iter().find(|f| {
        (f.relative_path.ends_with("METADATA") && f.relative_path.contains(".dist-info"))
            || f.relative_path.ends_with("PKG-INFO")
            || f.relative_path.ends_with("pyproject.toml")
    }) {
        let meta_text = fs::read_to_string(&wheel_or_pkg_meta.absolute_path).unwrap_or_default();
        for line in meta_text.lines() {
            if let Some(rest) = line.strip_prefix("Requires-Dist:") {
                let dep_tok = rest
                    .trim()
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !dep_tok.is_empty() {
                    declared_pypi_reqs.push(dep_tok.replace('-', "_").to_ascii_lowercase());
                }
            }
        }
        let has_setup_py = non_meta_files
            .iter()
            .any(|f| f.relative_path.ends_with("setup.py"));
        if !has_setup_py
            && !has_pyi_stubs
            && py_module_nonempty_bytes == 0
            && code_or_bin_count == 0
        {
            out.findings.push(Finding {
                rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                title: "Hollow PyPI Archive with Zero Non-Empty Python Modules".to_string(),
                description: format!(
                    "PyPI archive '{}' contains metadata (`{}`) with {py_module_count} Python files ({py_module_nonempty_bytes} total bytes of module code) and zero executable module code, a signature of namespace-squatting or broken malicious packages.",
                    artifact.resolved_name, wheel_or_pkg_meta.relative_path
                ),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::InstallHookExecution,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(wheel_or_pkg_meta.relative_path.clone()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(meta_text.lines().count().max(1)),
                evidence_snippet: Some(meta_text.chars().take(260).collect()),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(
                    "Do not install hollow PyPI packages that contain zero bytes of module implementation."
                        .to_string(),
                ),
            });
        }
    }

    // Verify PyPI `entry_points.txt` (`console_scripts` / `gui_scripts`) target modules exist
    for ep_file in non_meta_files
        .iter()
        .filter(|f| f.relative_path.ends_with("entry_points.txt"))
    {
        let Ok(ep_text) = fs::read_to_string(&ep_file.absolute_path) else {
            continue;
        };
        let mut in_scripts_section = false;
        for line in ep_text.lines() {
            let t = line.trim();
            if t.starts_with('[') && t.ends_with(']') {
                in_scripts_section = t == "[console_scripts]" || t == "[gui_scripts]";
                continue;
            }
            if !in_scripts_section || t.is_empty() || t.starts_with('#') {
                continue;
            }
            let Some((_, rhs)) = t.split_once('=') else {
                continue;
            };
            let mod_spec = rhs.trim().split(':').next().unwrap_or("").trim();
            if mod_spec.is_empty() {
                continue;
            }
            let root_mod = mod_spec
                .split('.')
                .next()
                .unwrap_or(mod_spec)
                .replace('-', "_")
                .to_ascii_lowercase();
            let rel_mod_path = mod_spec.replace('.', "/");
            let cand_py = format!("{rel_mod_path}.py");
            let cand_init = format!("{rel_mod_path}/__init__.py");
            let leaf_mod = mod_spec.rsplit('.').next().unwrap_or(mod_spec);
            let cand_leaf_py = format!("{leaf_mod}.py");

            let provided_by_requirement = declared_pypi_reqs
                .iter()
                .any(|req| req == &root_mod || req.split('_').any(|token| token == root_mod));
            let target_exists = provided_by_requirement
                || non_meta_files.iter().any(|f| {
                    f.size_bytes > 0
                        && (f.relative_path.ends_with(&cand_py)
                            || f.relative_path.ends_with(&cand_init)
                            || f.relative_path
                                .ends_with(&format!("/{rel_mod_path}/__init__.py"))
                            || f.relative_path
                                .ends_with(&format!("/{rel_mod_path}.py/{rel_mod_path}.py"))
                            || f.relative_path.ends_with(&cand_leaf_py)
                            || f.relative_path.ends_with(".so")
                            || f.relative_path.ends_with(".pyd"))
                });

            if !target_exists {
                let has_deliverable_py_module = py_module_files.iter().any(|f| {
                    let fname = f.relative_path.rsplit('/').next().unwrap_or("");
                    f.size_bytes > 0
                        && !fname.eq_ignore_ascii_case("setup.py")
                        && !antibluff_core::classify_file_role(&f.relative_path, f.kind, true)
                            .is_non_delivery()
                });
                let is_template_placeholder = t.starts_with("your_package_name")
                    || t.starts_with("your-package-name")
                    || mod_spec.starts_with("your_package")
                    || mod_spec.starts_with("your_module");
                let (ep_sev, ep_conf) = if is_template_placeholder {
                    (Severity::High, Confidence::High)
                } else if !has_deliverable_py_module {
                    (Severity::High, Confidence::Medium)
                } else {
                    (Severity::Medium, Confidence::Medium)
                };
                out.findings.push(Finding {
                    rule_id: "MANIFEST-BROKEN-IMPORT-001".to_string(),
                    title: format!("Broken PyPI Console Script Entrypoint Target ('{t}')"),
                    description: format!(
                        "`{}` declares script entrypoint `{t}`, but target Python module `{mod_spec}` does not exist (or is 0 bytes / replaced by a non-Python executable) in the archive.",
                        ep_file.relative_path
                    ),
                    severity: ep_sev,
                    confidence: ep_conf,
                    category: ThreatCategory::InstallHookExecution,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(ep_file.relative_path.clone()),
                    file_kind: None,
                    start_line: Some(1),
                    end_line: Some(ep_text.lines().count().max(1)),
                    evidence_snippet: Some(t.to_string()),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-829".to_string()],
                    remediation: Some(
                        "Inspect the archive for mismatched script filenames or bundled `.exe` binaries masquerading as Python console entrypoints."
                            .to_string(),
                    ),
                });
                break;
            }
        }
    }

    // Pure-Python wheel (`Root-Is-Purelib: true` + `*-none-*` ABI tag) covertly shipping and
    // loading a compiled native shared library via `ctypes`
    if let Some(wheel_file) = non_meta_files
        .iter()
        .find(|f| f.relative_path.ends_with(".dist-info/WHEEL") || f.relative_path == "WHEEL")
    {
        if let Ok(wheel_txt) = fs::read_to_string(&wheel_file.absolute_path) {
            let low_w = wheel_txt.to_ascii_lowercase();
            let declares_purelib_none_abi = low_w.contains("root-is-purelib: true")
                && low_w
                    .lines()
                    .any(|ln| ln.trim_start().starts_with("tag:") && ln.contains("-none-"));
            if declares_purelib_none_abi {
                let native_libs: Vec<&ArtifactFile> = non_meta_files
                    .iter()
                    .copied()
                    .filter(|f| {
                        let lp = f.relative_path.to_ascii_lowercase();
                        f.kind.is_native_binary()
                            && (lp.ends_with(".so")
                                || lp.ends_with(".dll")
                                || lp.ends_with(".dylib")
                                || lp.ends_with(".pyd"))
                    })
                    .collect();
                if !native_libs.is_empty() {
                    let loaded_via_ctypes = py_module_files.iter().any(|pyf| {
                        fs::read_to_string(&pyf.absolute_path).is_ok_and(|code| {
                            code.contains("ctypes")
                                && native_libs.iter().any(|nl| {
                                    let base = nl
                                        .relative_path
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or(&nl.relative_path);
                                    code.contains(base)
                                })
                        })
                    });
                    if loaded_via_ctypes {
                        let lib_path = native_libs[0].relative_path.clone();
                        out.findings.push(Finding {
                            rule_id: "MANIFEST-HOLLOW-PKG-001".to_string(),
                            title: format!(
                                "Pure-Python Wheel (`py3-none`) Covertly Loading Bundled Native Library (`{lib_path}`)"
                            ),
                            description: format!(
                                "Wheel metadata (`{}`) declares `Root-Is-Purelib: true` with a `*-none-*` pure-Python ABI tag, yet bundles compiled native binary `{lib_path}` ({} bytes) and loads it via `ctypes`.",
                                wheel_file.relative_path, native_libs[0].size_bytes
                            ),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            category: ThreatCategory::SuspiciousBinaryCapability,
                            engine: DetectionEngine::ManifestAudit,
                            file_path: Some(lib_path),
                            file_kind: Some(native_libs[0].kind),
                            start_line: Some(1),
                            end_line: Some(1),
                            evidence_snippet: Some(wheel_txt.trim().chars().take(220).collect()),
                            cve_ids: vec![],
                            cwe_ids: vec!["CWE-506".to_string(), "CWE-829".to_string()],
                            remediation: Some(
                                "Quarantine pure-Python wheels that covertly embed and `ctypes`-load undeclared native binaries."
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
        }
    }
}
