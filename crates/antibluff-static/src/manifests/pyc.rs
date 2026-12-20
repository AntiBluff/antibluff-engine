//! Precompiled `.pyc` bytecode tampering inspection.

use super::*;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use std::fs;

/// Inspect precompiled Python `.pyc` bytecode files for tampering where the `.pyc` contains
/// execution/environment/network symbols (`eval`, `exec`, `environ`, `subprocess`, `PWNED`) absent from the `.py` source.
pub(super) fn inspect_pyc_bytecode_anomalies(
    non_meta_files: &[&antibluff_core::ArtifactFile],
    out: &mut ManifestAnalysisOutput,
) {
    for pyc_f in non_meta_files.iter().filter(|f| {
        let low = f.relative_path.to_ascii_lowercase();
        low.ends_with(".pyc")
            && !low.contains("/node_modules/")
            && !low.starts_with("node_modules/")
    }) {
        let Ok(bytes) = fs::read(&pyc_f.absolute_path) else {
            continue;
        };
        let lossy = String::from_utf8_lossy(&bytes);
        let mut pyc_caps = Vec::new();
        for marker in &[
            "eval",
            "exec",
            "environ",
            "subprocess",
            "Popen",
            "b64decode",
            "PWNED",
            "unsafe code execution",
        ] {
            if lossy.contains(marker) {
                pyc_caps.push(*marker);
            }
        }
        if pyc_caps.is_empty() {
            continue;
        }

        // Derive the corresponding `.py` module stem (`__pycache__/utils.cpython-312.pyc` -> `utils.py`)
        let fname = pyc_f
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or(&pyc_f.relative_path);
        let stem = fname.split('.').next().unwrap_or(fname);
        let target_py = format!("{}.py", stem);
        // The true sibling lives in the pyc's OWN directory (`pkg/__pycache__/x.pyc` compares
        // against `pkg/x.py`). Falling back to any file whose basename matches is ambiguous
        // for common module names (`__init__.py`, `_compat.py`): a vendored package's
        // unrelated `__init__.py` would be compared against another package's bytecode and
        // every marker would look injected. Prefer the exact sibling; otherwise require the
        // marker to be absent from EVERY basename candidate before calling it injected.
        let exact_sibling = match pyc_f.relative_path.rsplit_once('/') {
            Some((dir, _)) => format!("{}/{}", dir, target_py),
            None => target_py.clone(),
        };
        let exact_match = non_meta_files
            .iter()
            .find(|f| f.relative_path == exact_sibling)
            .and_then(|f| fs::read_to_string(&f.absolute_path).ok());
        let matching_py_text = match exact_match {
            Some(text) => text,
            None => {
                let mut combined = String::new();
                for f in non_meta_files
                    .iter()
                    .filter(|f| f.relative_path.ends_with(&target_py))
                    .take(64)
                {
                    if let Ok(text) = fs::read_to_string(&f.absolute_path) {
                        combined.push_str(&text);
                        combined.push('\n');
                    }
                }
                combined
            }
        };

        let injected: Vec<&str> = pyc_caps
            .into_iter()
            .filter(|&m| !matching_py_text.contains(m))
            .collect();

        if !injected.is_empty() {
            out.findings.push(Finding {
                rule_id: "MANIFEST-PYC-TAMPER-001".to_string(),
                title: format!(
                    "Precompiled `.pyc` Bytecode Tampering / Source-Bytecode Mismatch ('{}')",
                    pyc_f.relative_path
                ),
                description: format!(
                    "Precompiled bytecode file '{}' embeds sensitive execution/environment symbols {:?} that do not exist in the corresponding Python source file `{}`.",
                    pyc_f.relative_path, injected, target_py
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(pyc_f.relative_path.clone()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(1),
                evidence_snippet: Some(format!(
                    "{} contains {:?} absent from {}",
                    pyc_f.relative_path, injected, target_py
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Delete all precompiled `__pycache__/*.pyc` files and re-inspect the bytecode payload."
                        .to_string(),
                ),
            });
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_core::ArtifactFile;

    fn scratch(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "antibluff-pyc-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &std::path::Path, rel: &str, content: &str) -> ArtifactFile {
        let abs = dir.join(rel);
        std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
        std::fs::write(&abs, content).unwrap();
        ArtifactFile {
            relative_path: rel.to_string(),
            absolute_path: abs,
            size_bytes: content.len() as u64,
            sha256: String::new(),
            kind: antibluff_core::FileKind::Other,
        }
    }

    fn run(files: &[ArtifactFile]) -> ManifestAnalysisOutput {
        let refs: Vec<&ArtifactFile> = files.iter().collect();
        let mut out = ManifestAnalysisOutput::default();
        inspect_pyc_bytecode_anomalies(&refs, &mut out);
        out
    }

    /// Regression (found scanning a first-party Python extension's bundled libs): a pyc
    /// whose markers exist in its same-directory `__init__.py` must not be compared against
    /// an unrelated vendored package's `__init__.py` that sorts first.
    #[test]
    fn same_directory_sibling_wins_over_unrelated_same_named_modules() {
        let dir = scratch("sibling");
        let files = vec![
            write(
                &dir,
                "python_files/lib/otherlib/attr/__init__.py",
                "import attr\n",
            ),
            write(
                &dir,
                "python_files/lib/vendorlib/__pycache__/__init__.cpython-311.pyc",
                "environ",
            ),
            write(
                &dir,
                "python_files/lib/vendorlib/__init__.py",
                "import os\nos.environ.get(\"X\")\n",
            ),
        ];
        let out = run(&files);
        assert!(out.findings.is_empty(), "{:?}", out.findings);
    }

    /// A marker absent from every plausible source is still injected bytecode.
    #[test]
    fn real_tampering_still_fires() {
        let dir = scratch("tamper");
        let files = vec![
            write(&dir, "pkg_a/_compat.py", "x = 1\n"),
            write(&dir, "pkg_b/_compat.py", "y = 2\n"),
            write(&dir, "pkg_a/__pycache__/_compat.cpython-311.pyc", "eval"),
        ];
        let out = run(&files);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule_id, "MANIFEST-PYC-TAMPER-001");
    }

    /// Bytecode shipped with no source at all keeps the rule's original semantics.
    #[test]
    fn sourceless_pyc_with_markers_fires() {
        let dir = scratch("sourceless");
        let files = vec![write(
            &dir,
            "orphan/__pycache__/loader.cpython-311.pyc",
            "Popen b64decode",
        )];
        let out = run(&files);
        assert_eq!(out.findings.len(), 1);
    }
}
