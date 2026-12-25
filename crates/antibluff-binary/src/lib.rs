pub mod ghidra;
pub mod goblin_triage;

use antibluff_core::{
    BinaryAnalysisSummary, ExtractedArtifact, FileKind, Finding, ResultCache, SuspiciousSlice,
};
use anyhow::Result;
use ghidra::{
    discover_ghidra_environment, ghidra_cache_path, read_ghidra_cache, run_ghidra_headless,
    write_ghidra_cache, GhidraEnvironment,
};
use goblin_triage::{triage_binary, GoblinTriageResult};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct BinaryScanConfig {
    pub enable_ghidra: bool,
    pub max_ghidra_binaries: usize,
    pub ghidra_timeout_secs: u64,
    /// Skip expensive Ghidra headless decompilation when Stage-2 static analysis has already
    /// established a `Critical/High` hard-invariant malware finding. Goblin fast triage always
    /// still runs. Configurable via `ANTIBLUFF_GHIDRA_SKIP_ON_HARD_INVARIANT`.
    pub skip_ghidra_on_hard_invariant: bool,
}

impl Default for BinaryScanConfig {
    fn default() -> Self {
        let skip_ghidra_on_hard_invariant =
            std::env::var("ANTIBLUFF_GHIDRA_SKIP_ON_HARD_INVARIANT")
                .map(|v| {
                    !matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "0" | "false" | "no" | "off"
                    )
                })
                .unwrap_or(true);
        Self {
            enable_ghidra: true,
            max_ghidra_binaries: 2,
            ghidra_timeout_secs: 25,
            skip_ghidra_on_hard_invariant,
        }
    }
}

#[derive(Debug, Default)]
pub struct BinaryScanOutput {
    pub summaries: Vec<BinaryAnalysisSummary>,
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
}

pub struct BinaryAnalyzer {
    config: BinaryScanConfig,
    ghidra_env: Option<GhidraEnvironment>,
    triage_cache: ResultCache,
    cache_dir: PathBuf,
}

impl Default for BinaryAnalyzer {
    fn default() -> Self {
        Self::new(BinaryScanConfig::default())
    }
}

impl BinaryAnalyzer {
    pub fn new(config: BinaryScanConfig) -> Self {
        Self::with_cache_dir(config, &antibluff_core::default_cache_dir())
    }

    pub fn with_cache_dir(config: BinaryScanConfig, cache_dir: &Path) -> Self {
        let ghidra_env = if config.enable_ghidra {
            discover_ghidra_environment()
        } else {
            None
        };
        Self {
            config,
            ghidra_env,
            triage_cache: ResultCache::open(cache_dir.join("binary-triage.redb"), 2048),
            cache_dir: cache_dir.to_path_buf(),
        }
    }

    pub fn ghidra_environment(&self) -> Option<&GhidraEnvironment> {
        self.ghidra_env.as_ref()
    }

    pub fn analyze_artifact(&self, artifact: &ExtractedArtifact) -> Result<BinaryScanOutput> {
        self.analyze_artifact_with_ghidra(artifact, self.config.enable_ghidra)
    }

    /// Run Goblin fast triage on all native binaries in `artifact`, optionally running
    /// Ghidra headless decompilation when both `self.config.enable_ghidra` and `allow_ghidra`
    /// are true.
    pub fn analyze_artifact_with_ghidra(
        &self,
        artifact: &ExtractedArtifact,
        allow_ghidra: bool,
    ) -> Result<BinaryScanOutput> {
        let mut out = BinaryScanOutput::default();
        let mut ghidra_runs = 0usize;
        let mut seen_sha256 = std::collections::BTreeSet::new();

        let has_non_node_modules_files = artifact.files.iter().any(|f| {
            !f.relative_path.contains("/node_modules/")
                && !f.relative_path.starts_with("node_modules/")
        });
        let has_wheel_subdir = artifact
            .files
            .iter()
            .any(|f| f.relative_path.starts_with("wheel/"));

        for file in &artifact.files {
            if !matches!(
                file.kind,
                FileKind::NativeMachO | FileKind::NativeElf | FileKind::NativePe
            ) {
                continue;
            }
            // Skip nested sub-dependency binaries inside `node_modules/`, test fixture binaries, intermediate `.o` object files,
            // bundled third-party system shared libraries in Python wheel `.dylibs/`/`.libs/`, and redundant `sdist/` binaries when `wheel/` is present.
            if (has_non_node_modules_files
                && (file.relative_path.contains("/node_modules/")
                    || file.relative_path.starts_with("node_modules/")))
                || (has_wheel_subdir && file.relative_path.starts_with("sdist/"))
                || file.relative_path.contains("/.dylibs/")
                || file.relative_path.contains("/.libs/")
                || file.relative_path.contains("/test/")
                || file.relative_path.contains("/tests/")
                || file.relative_path.ends_with(".o")
            {
                continue;
            }

            if !seen_sha256.insert(file.sha256.clone()) {
                continue;
            }

            let Ok(bytes) = fs::read(&file.absolute_path) else {
                continue;
            };
            let content_sha = if is_content_sha(&file.sha256) {
                file.sha256.clone()
            } else {
                sha256_hex(&bytes)
            };
            let triage_key = triage_cache_key(&content_sha, &file.relative_path);

            let mut triage = if let Some(cached) = self
                .triage_cache
                .get_json::<GoblinTriageResult>(&triage_key)
            {
                cached
            } else {
                let Ok(fresh) = triage_binary(&file.relative_path, &bytes) else {
                    continue;
                };
                self.triage_cache.insert_json(&triage_key, &fresh);
                fresh
            };

            out.findings.append(&mut triage.findings);
            out.suspicious_slices.append(&mut triage.suspicious_slices);

            if self.config.enable_ghidra
                && allow_ghidra
                && triage.should_escalate_to_ghidra
                && ghidra_runs < self.config.max_ghidra_binaries
                && bytes.len() <= 16 * 1024 * 1024
            {
                if let Some(ref env) = self.ghidra_env {
                    ghidra_runs += 1;
                    let cache_path = ghidra_cache_path(&self.cache_dir, &content_sha);
                    if let Some(cached) = read_ghidra_cache(&cache_path) {
                        apply_ghidra_script(&mut triage, &mut out, &file.relative_path, &cached);
                    } else {
                        match run_ghidra_headless(
                            env,
                            &file.absolute_path,
                            &file.relative_path,
                            self.config.ghidra_timeout_secs,
                        ) {
                            Ok(ghidra_res) => {
                                write_ghidra_cache(
                                    &cache_path,
                                    ghidra_res.total_functions,
                                    &ghidra_res.sink_functions,
                                );
                                apply_ghidra_script(
                                    &mut triage,
                                    &mut out,
                                    &file.relative_path,
                                    &ghidra::CachedGhidraScript {
                                        total_functions: ghidra_res.total_functions,
                                        sink_functions: ghidra_res.sink_functions,
                                    },
                                );
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "Ghidra headless analysis failed for {}: {}",
                                    file.relative_path,
                                    e
                                );
                            }
                        }
                    }
                }
            }

            out.summaries.push(triage.summary);
        }

        Ok(out)
    }
}

fn apply_ghidra_script(
    triage: &mut GoblinTriageResult,
    out: &mut BinaryScanOutput,
    relative_path: &str,
    script: &ghidra::CachedGhidraScript,
) {
    triage.summary.ghidra_analyzed = true;
    triage.summary.ghidra_functions_total = script.total_functions;
    triage.summary.ghidra_sink_functions = script.sink_functions.clone();
    let (mut findings, mut slices) =
        ghidra::build_ghidra_findings(relative_path, &script.sink_functions);
    out.findings.append(&mut findings);
    out.suspicious_slices.append(&mut slices);
}

fn is_content_sha(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Path is part of the key: masquerade and "standard shared library" rules depend on the
/// filename, not only the bytes. `goblin-v1` is the logic epoch.
fn triage_cache_key(content_sha: &str, relative_path: &str) -> String {
    sha256_hex(format!("goblin-v1\n{content_sha}\n{relative_path}").as_bytes())
}
