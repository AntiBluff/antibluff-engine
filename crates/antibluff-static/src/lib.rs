pub mod ast_taint;
pub mod deobfuscate;
pub mod file_cache;
pub mod manifests;
pub mod plugins;
pub mod provenance;
pub mod slicing;
pub mod trusted_providers;
pub mod yara_engine;

mod analyzer;
mod entrypoints;
mod fallback_slicing;
mod file_analysis;
mod scan_files;
mod skill_files;

#[cfg(test)]
mod lib_tests;

pub use entrypoints::{collect_lifecycle_hook_script_paths, html_delivery_paths};

use crate::file_cache::{
    file_cache_key, is_content_sha, static_rules_version, FileResultCache, StoredFileStatic,
};
use crate::yara_engine::YaraEngine;
use antibluff_core::{ArtifactFile, Finding, SuspiciousSlice};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct StaticScanOutput {
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
    pub trusted_provider: Option<trusted_providers::VerifiedProviderMatch>,
    /// Stage-2 findings lowered by trusted-provider Layer 2, recorded so later stages
    /// (Stage 3 native binary analysis or Stage 3b registry provenance) can restore
    /// their original confidence if a Layer-1 hard compromise invariant fires.
    pub trusted_provider_deescalations: Vec<trusted_providers::TrustedProviderDeescalation>,
    /// Files served from the content-addressed per-file cache during this call.
    pub file_cache_hits: usize,
    /// Files analyzed because the cache had no entry.
    pub file_cache_misses: usize,
}

pub(crate) struct PerFileStatic {
    pub(crate) output: StaticScanOutput,
    pub(crate) module_summary: Option<ast_taint::FileModuleSummary>,
    pub(crate) from_cache: bool,
}

pub(crate) struct StaticInner {
    pub(crate) yara: YaraEngine,
    pub(crate) cache: FileResultCache,
    pub(crate) rules_version: String,
    pub(crate) extra_rules: String,
}

pub struct StaticAnalyzer {
    pub(crate) inner: Arc<StaticInner>,
}

impl Clone for StaticAnalyzer {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Default for StaticAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticAnalyzer {
    pub fn new() -> Self {
        Self::with_cache_dir(&antibluff_core::default_cache_dir())
    }

    pub fn with_cache_dir(cache_dir: &Path) -> Self {
        let rules_version = static_rules_version("");
        Self {
            inner: Arc::new(StaticInner {
                yara: YaraEngine::new(),
                cache: FileResultCache::open(&cache_dir.join("file-static.redb")),
                rules_version,
                extra_rules: String::new(),
            }),
        }
    }

    pub fn load_yara_file(&mut self, path: &Path) -> Result<usize> {
        let content = fs::read_to_string(path)?;
        let inner = Arc::get_mut(&mut self.inner).context(
            "cannot load YARA rules after the analyzer has been shared with another task",
        )?;
        let loaded = inner.yara.load_additional_rules_file(path)?;
        inner.extra_rules.push_str(&content);
        inner.extra_rules.push('\n');
        inner.rules_version = static_rules_version(&inner.extra_rules);
        Ok(loaded)
    }

    pub fn yara_engine(&self) -> &YaraEngine {
        &self.inner.yara
    }

    pub fn analyze_single_file(&self, file: &ArtifactFile) -> StaticScanOutput {
        self.analyze_single_file_with_hooks(file, &BTreeSet::new(), &BTreeSet::new())
    }

    pub(crate) fn analyze_single_file_cached(
        &self,
        file: &ArtifactFile,
        lifecycle_hook_scripts: &BTreeSet<String>,
        html_delivery: &BTreeSet<String>,
    ) -> PerFileStatic {
        let hook = lifecycle_hook_scripts.contains(&file.relative_path);
        let file_is_html_delivery = html_delivery.contains(&file.relative_path);
        let content_sha: Cow<'_, str> = if is_content_sha(&file.sha256) {
            Cow::Borrowed(&file.sha256)
        } else {
            match fs::read(&file.absolute_path) {
                Ok(bytes) => Cow::Owned(hex::encode(Sha256::digest(&bytes))),
                Err(_) => {
                    ast_taint::clear_stashed_module_summary();
                    let mut output = self.analyze_single_file_with_hooks(
                        file,
                        lifecycle_hook_scripts,
                        html_delivery,
                    );
                    for f in &mut output.findings {
                        f.file_kind.get_or_insert(file.kind);
                    }
                    return PerFileStatic {
                        output,
                        module_summary: ast_taint::take_stashed_module_summary(),
                        from_cache: false,
                    };
                }
            }
        };
        let key = file_cache_key(
            &content_sha,
            &file.relative_path,
            file.kind,
            hook,
            file_is_html_delivery,
            &self.inner.rules_version,
        );
        if let Some(stored) = self.inner.cache.get(&key) {
            return PerFileStatic {
                output: StaticScanOutput {
                    findings: stored.findings,
                    suspicious_slices: stored.suspicious_slices,
                    ..StaticScanOutput::default()
                },
                module_summary: stored.module_summary,
                from_cache: true,
            };
        }
        ast_taint::clear_stashed_module_summary();
        let mut output =
            self.analyze_single_file_with_hooks(file, lifecycle_hook_scripts, html_delivery);
        for f in &mut output.findings {
            f.file_kind.get_or_insert(file.kind);
        }
        let module_summary = ast_taint::take_stashed_module_summary();
        if fs::metadata(&file.absolute_path).is_ok() {
            self.inner.cache.insert(
                &key,
                &StoredFileStatic {
                    findings: output.findings.clone(),
                    suspicious_slices: output.suspicious_slices.clone(),
                    module_summary: module_summary.clone(),
                },
            );
        }
        PerFileStatic {
            output,
            module_summary,
            from_cache: false,
        }
    }
}
