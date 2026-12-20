//! Artifact file filtering and cross-file module summary taint propagation.

use crate::{ast_taint, deobfuscate, StaticScanOutput};
use antibluff_core::{ArtifactFile, ExtractedArtifact, FileKind};
use std::collections::BTreeMap;
use std::fs;

pub(crate) struct ArtifactScanFlags {
    pub(crate) has_non_sources_files: bool,
    pub(crate) is_vsix_archive: bool,
    pub(crate) has_non_node_modules_code: bool,
    pub(crate) has_python_or_npm_pkg_markers: bool,
    pub(crate) has_skill_md: bool,
    pub(crate) has_wheel_subdir: bool,
}

impl ArtifactScanFlags {
    pub(crate) fn from_artifact(artifact: &ExtractedArtifact) -> Self {
        // Research datasets store an upstream reference copy under `/sources/` alongside a
        // `package_info-<name>-<ver>.json` metadata dump. Only exclude `/sources/` when that
        // dataset marker is present and it is not a Python subpackage (`__init__.py`), so
        // legitimate packages with a `pkg/sources/` module are still analyzed.
        let has_dataset_pkg_info = artifact.files.iter().any(|f| {
            let fname = f
                .relative_path
                .rsplit('/')
                .next()
                .unwrap_or(&f.relative_path);
            fname.starts_with("package_info-") && fname.ends_with(".json")
        });
        let has_sources_init_py = artifact.files.iter().any(|f| {
            f.relative_path.ends_with("/sources/__init__.py")
                || f.relative_path == "sources/__init__.py"
        });
        let has_non_sources_files = has_dataset_pkg_info
            && !has_sources_init_py
            && artifact.files.iter().any(|f| {
                !f.relative_path.contains("/sources/") && !f.relative_path.starts_with("sources/")
            });
        // An unpacked-or-installed VSIX: the archive shape (`extension.vsixmanifest`), or the
        // installed-extension shape (`~/.vscode/extensions/<id>-<ver>/.vsixmanifest`).
        let is_vsix_archive = artifact.files.iter().any(|f| {
            f.relative_path == "extension.vsixmanifest" || f.relative_path == ".vsixmanifest"
        });
        let has_non_node_modules_code = artifact.files.iter().any(|f| {
            !f.relative_path.contains("/node_modules/")
                && !f.relative_path.starts_with("node_modules/")
                && matches!(
                    f.kind,
                    FileKind::JavaScript
                        | FileKind::TypeScript
                        | FileKind::Python
                        | FileKind::Shell
                )
        });
        // Do not flag `README.md` inside standard Python sdist/wheel or npm packages as an AI Skill file
        let has_python_or_npm_pkg_markers = artifact.files.iter().any(|f| {
            f.relative_path.ends_with("PKG-INFO")
                || f.relative_path.ends_with("METADATA")
                || f.relative_path.ends_with("pyproject.toml")
                || f.relative_path.ends_with("Cargo.toml")
                || f.relative_path.ends_with("setup.py")
                || f.relative_path.ends_with("package.json")
        });
        let has_skill_md = artifact
            .files
            .iter()
            .any(|f| f.relative_path.to_ascii_lowercase().ends_with("skill.md"));
        let has_wheel_subdir = artifact
            .files
            .iter()
            .any(|f| f.relative_path.starts_with("wheel/"));

        Self {
            has_non_sources_files,
            is_vsix_archive,
            has_non_node_modules_code,
            has_python_or_npm_pkg_markers,
            has_skill_md,
            has_wheel_subdir,
        }
    }

    pub(crate) fn should_scan_file(&self, file: &ArtifactFile) -> bool {
        let rel = file.relative_path.as_str();
        if self.has_non_sources_files && (rel.contains("/sources/") || rel.starts_with("sources/"))
        {
            return false;
        }
        if self.has_wheel_subdir && rel.starts_with("sdist/") {
            return false;
        }
        if rel.contains("/winbuild/") {
            return false;
        }
        if self.has_non_node_modules_code
            && (rel.contains("/node_modules/") || rel.starts_with("node_modules/"))
        {
            let is_obf_bundled_dep_entry = (self.is_vsix_archive
                && file.size_bytes <= 4096
                && rel.ends_with("/index.js")
                && fs::read_to_string(&file.absolute_path)
                    .is_ok_and(|s| s.contains("_0x") && s.contains("while(!![])")))
                || (file.size_bytes <= 2048
                    && rel.ends_with(".js")
                    && fs::read_to_string(&file.absolute_path)
                        .is_ok_and(|s| s.contains("eval(Buffer.from(")));
            if !is_obf_bundled_dep_entry {
                return false;
            }
        }
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        if fname.starts_with("package_info-") && fname.ends_with(".json") {
            return false;
        }
        if fname.eq_ignore_ascii_case("readme.md")
            && self.has_python_or_npm_pkg_markers
            && !self.has_skill_md
        {
            return false;
        }
        true
    }

    pub(crate) fn is_cross_file_code(
        &self,
        file: &ArtifactFile,
        exclude_node_modules: bool,
    ) -> bool {
        let rel = file.relative_path.as_str();
        if self.has_non_sources_files && (rel.contains("/sources/") || rel.starts_with("sources/"))
        {
            return false;
        }
        if self.has_wheel_subdir && rel.starts_with("sdist/") {
            return false;
        }
        if rel.contains("/winbuild/") {
            return false;
        }
        if exclude_node_modules
            && self.has_non_node_modules_code
            && (rel.contains("/node_modules/") || rel.starts_with("node_modules/"))
        {
            return false;
        }
        matches!(
            file.kind,
            FileKind::JavaScript | FileKind::TypeScript | FileKind::Python
        ) && !rel.ends_with(".d.ts")
    }
}

/// Pass 2: Cross-file module summary taint propagation across local imports (`./helper`, `from .mod import ...`).
pub(crate) fn run_cross_file_taint_pass(
    artifact: &ExtractedArtifact,
    flags: &ArtifactScanFlags,
    module_summaries: &BTreeMap<String, ast_taint::FileModuleSummary>,
    combined: &mut StaticScanOutput,
) {
    let code_files_count = artifact
        .files
        .iter()
        .filter(|f| flags.is_cross_file_code(f, true))
        .count();
    if !(2..=150).contains(&code_files_count) {
        return;
    }
    let summaries: Vec<ast_taint::FileModuleSummary> = artifact
        .files
        .iter()
        .filter(|f| flags.is_cross_file_code(f, false))
        .filter_map(|f| {
            if let Some(summary) = module_summaries.get(&f.relative_path) {
                return Some(summary.clone());
            }
            let raw = fs::read(&f.absolute_path).ok()?;
            let norm = deobfuscate::normalize_source_bytes(&f.relative_path, &raw)?;
            ast_taint::extract_file_module_summary(&f.relative_path, f.kind, &norm.text)
        })
        .collect();
    let mut cross_out = ast_taint::analyze_cross_file_flows(&summaries);
    combined.findings.append(&mut cross_out.findings);
    combined
        .suspicious_slices
        .append(&mut cross_out.suspicious_slices);
}
