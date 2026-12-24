//! High-throughput in-process parallel batch scanning with shared `ResultCache`
//! (optional sharding) and OSV `/v1/querybatch` pre-warming.

use crate::{ScanPipeline, ENGINE_VERSION};
use antibluff_core::{ScanOptions, ScanReport, ShardedResultCache, TargetSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::sync::{mpsc, Semaphore};
use walkdir::WalkDir;

const REPORT_CACHE_MEMORY_CAP: usize = 4096;
const MAX_LOCAL_FINGERPRINT_FILES: usize = 2000;

/// One target queued for batch scanning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchTarget {
    /// Raw target spec (`npm:lodash@4.17.21`, `pypi:requests==2.32.3`, local path, etc.).
    pub target: String,
    /// Optional caller-provided identifier echoed back in [`BatchOutcome`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional passthrough metadata echoed back in [`BatchOutcome`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl BatchTarget {
    #[must_use]
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            id: None,
            metadata: None,
        }
    }
}

/// Terminal status for one target in a batch run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BatchStatus {
    Ok,
    Error,
    Timeout,
}

/// Result record emitted for each target in a batch run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchOutcome {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub status: BatchStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ScanReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_ms: u64,
}

/// Tuning knobs for [`ScanPipeline::execute_batch`].
#[derive(Debug, Clone)]
pub struct BatchConfig {
    /// Maximum concurrent scans in-process (clamped to `>= 1`).
    pub concurrency: usize,
    /// Optional per-target wall-clock timeout in seconds.
    pub timeout_secs: Option<u64>,
    /// Reuse and populate the shared package-level report cache in `cache_dir`.
    /// Bypassed automatically when `ScanOptions::force_refresh` is `true`.
    pub use_report_cache: bool,
    /// Number of `redb` shards for the shared report cache (`1` = `report-cache.redb`,
    /// `> 1` = `report-cache-shard-XX.redb`).
    pub cache_shards: usize,
    /// Batch-query OSV `/v1/querybatch` for all uncached pinned targets before spawning workers.
    pub prewarm_osv: bool,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            timeout_secs: None,
            use_report_cache: true,
            cache_shards: 1,
            prewarm_osv: true,
        }
    }
}

/// Aggregate counters returned once a batch finishes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchSummary {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub cache_hits: usize,
    pub osv_prewarmed: usize,
    pub verdict_counts: BTreeMap<String, usize>,
    pub wall_ms: u64,
}

/// Shared, epoch-checked package report cache backed by [`ShardedResultCache`].
pub struct ReportCache {
    inner: ShardedResultCache,
}

impl ReportCache {
    #[must_use]
    pub fn open(cache_dir: &Path, shards: usize) -> Self {
        Self {
            inner: ShardedResultCache::open(
                cache_dir,
                "report-cache",
                shards.max(1),
                REPORT_CACHE_MEMORY_CAP,
            ),
        }
    }

    #[must_use]
    pub fn is_persistent(&self) -> bool {
        self.inner.is_persistent()
    }

    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.inner.shard_count()
    }

    /// Look up a cached report for `spec`, validating `ENGINE_VERSION` and rescoring
    /// with the current verdict formula.
    #[must_use]
    pub fn load(&self, key: &str) -> Option<ScanReport> {
        let mut cached = self.inner.get_json::<ScanReport>(key)?;
        if cached.engine_version != ENGINE_VERSION {
            return None;
        }
        let (score, verdict) = ScanReport::compute_score_and_verdict(&cached.findings);
        cached.risk_score = score;
        cached.verdict = verdict;
        cached.cache_hit = true;
        cached.usage = None;
        Some(cached)
    }

    pub fn store(&self, key: &str, report: &ScanReport) {
        self.inner.insert_json(key, report);
    }
}

/// Compute a deterministic SHA-256 report cache key covering the target, scan options,
/// Stage-4 auditor identity, and loaded skills digest.
///
/// For local-path targets, includes a fast metadata fingerprint `(path, size, mtime)` of
/// files under the path so edits invalidate cached reports automatically. Returns `None`
/// if a local path is too large or unreadable to fingerprint cheaply.
pub(crate) fn compute_report_cache_key(
    spec: &TargetSpec,
    options: &ScanOptions,
    auditor_mode: &str,
    auditor_description: Option<&str>,
    skills_digest: &str,
) -> Option<String> {
    let local_fingerprint = match spec.local_path.as_deref() {
        Some(path) => Some(fingerprint_local_path(path)?),
        None => None,
    };

    let mut fingerprint = json!({
        "cve": options.enable_cve,
        "static": options.enable_static,
        "binary": options.enable_binary,
        "ghidra": options.enable_ghidra,
        "llm": options.enable_llm,
        "registry_metadata": options.enable_registry_metadata,
        "block_on_suspicious": options.block_on_suspicious,
        "auditor_mode": auditor_mode,
        "auditor_description": auditor_description.unwrap_or(""),
    });
    if !skills_digest.is_empty() {
        fingerprint["skills"] = json!(skills_digest);
    }
    if let Some(fp) = local_fingerprint {
        fingerprint["local_fp"] = json!(fp);
    }
    let canonical = format!("batch-report\n{}\n{fingerprint}", spec.raw_input);
    Some(hex::encode(Sha256::digest(canonical.as_bytes())))
}

fn fingerprint_local_path(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let mut entries: Vec<(String, u64, u128)> = Vec::new();
    if meta.is_file() {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        entries.push((String::new(), meta.len(), mtime));
    } else if meta.is_dir() {
        for entry in WalkDir::new(path).into_iter().filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            if entries.len() >= MAX_LOCAL_FINGERPRINT_FILES {
                return None;
            }
            let Ok(file_meta) = entry.metadata() else {
                continue;
            };
            let rel = entry
                .path()
                .strip_prefix(path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            let mtime = file_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            entries.push((rel, file_meta.len(), mtime));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
    } else {
        return None;
    }

    let mut hasher = Sha256::new();
    for (rel, len, mtime) in entries {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(mtime.to_le_bytes());
    }
    Some(hex::encode(hasher.finalize()))
}

struct PendingScan {
    item: BatchTarget,
    spec: TargetSpec,
    cache_key: Option<String>,
}

impl ScanPipeline {
    /// Execute a batch of targets in parallel inside one process, sharing stage caches,
    /// an optional sharded report cache, and batched OSV `/v1/querybatch` pre-warming.
    ///
    /// `on_outcome` is invoked on the caller's task as each target completes so callers
    /// can stream JSONL output incrementally.
    pub async fn execute_batch<F>(
        self: &Arc<Self>,
        targets: Vec<BatchTarget>,
        options: &ScanOptions,
        config: &BatchConfig,
        mut on_outcome: F,
    ) -> BatchSummary
    where
        F: FnMut(&BatchOutcome),
    {
        let batch_started = Instant::now();
        let mut summary = BatchSummary {
            total: targets.len(),
            ..BatchSummary::default()
        };

        let report_cache = config
            .use_report_cache
            .then(|| Arc::new(ReportCache::open(self.cache_dir(), config.cache_shards)));
        let auditor_mode = self.auditor_mode();
        let auditor_desc = self.auditor_description();
        let skills_digest = self.skills_digest();

        let mut pending: Vec<PendingScan> = Vec::with_capacity(targets.len());

        for item in targets {
            let item_started = Instant::now();
            let spec = match TargetSpec::parse(&item.target) {
                Ok(spec) => spec,
                Err(err) => {
                    let outcome = BatchOutcome {
                        target: item.target,
                        id: item.id,
                        metadata: item.metadata,
                        status: BatchStatus::Error,
                        report: None,
                        error: Some(format!("Invalid target spec: {err:#}")),
                        elapsed_ms: item_started.elapsed().as_millis() as u64,
                    };
                    record_outcome(&mut summary, &outcome);
                    on_outcome(&outcome);
                    continue;
                }
            };

            let cache_key = report_cache.as_ref().and_then(|_| {
                compute_report_cache_key(
                    &spec,
                    options,
                    auditor_mode,
                    auditor_desc.as_deref(),
                    skills_digest,
                )
            });

            if !options.force_refresh {
                if let (Some(cache), Some(key)) = (report_cache.as_ref(), cache_key.as_deref()) {
                    if let Some(report) = cache.load(key) {
                        let outcome = BatchOutcome {
                            target: item.target,
                            id: item.id,
                            metadata: item.metadata,
                            status: BatchStatus::Ok,
                            report: Some(report),
                            error: None,
                            elapsed_ms: item_started.elapsed().as_millis() as u64,
                        };
                        record_outcome(&mut summary, &outcome);
                        on_outcome(&outcome);
                        continue;
                    }
                }
            }

            pending.push(PendingScan {
                item,
                spec,
                cache_key,
            });
        }

        if config.prewarm_osv && options.enable_cve && !pending.is_empty() {
            let specs: Vec<TargetSpec> = pending.iter().map(|p| p.spec.clone()).collect();
            let prewarmed = self.cve_scanner.prewarm_targets(&specs).await;
            summary.osv_prewarmed = prewarmed;
            if prewarmed > 0 {
                tracing::info!("Pre-warmed OSV cache for {prewarmed} pinned target(s)");
            }
        }

        if !pending.is_empty() {
            let semaphore = Arc::new(Semaphore::new(config.concurrency.max(1)));
            let (tx, mut rx) = mpsc::unbounded_channel::<BatchOutcome>();
            let timeout = config.timeout_secs.map(Duration::from_secs);

            let mut handles = Vec::with_capacity(pending.len());
            for job in pending {
                let permit_pool = Arc::clone(&semaphore);
                let pipeline = Arc::clone(self);
                let opts = options.clone();
                let cache = report_cache.clone();
                let tx = tx.clone();

                handles.push(tokio::spawn(async move {
                    let _permit = match permit_pool.acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let started = Instant::now();
                    let scan_fut = pipeline.execute(&job.spec, &opts);
                    let outcome = match timeout {
                        Some(limit) => match tokio::time::timeout(limit, scan_fut).await {
                            Ok(Ok(report)) => {
                                if let (Some(cache), Some(key)) =
                                    (cache.as_ref(), job.cache_key.as_deref())
                                {
                                    cache.store(key, &report);
                                }
                                BatchOutcome {
                                    target: job.item.target,
                                    id: job.item.id,
                                    metadata: job.item.metadata,
                                    status: BatchStatus::Ok,
                                    report: Some(report),
                                    error: None,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                }
                            }
                            Ok(Err(err)) => BatchOutcome {
                                target: job.item.target,
                                id: job.item.id,
                                metadata: job.item.metadata,
                                status: BatchStatus::Error,
                                report: None,
                                error: Some(format!("{err:#}")),
                                elapsed_ms: started.elapsed().as_millis() as u64,
                            },
                            Err(_) => BatchOutcome {
                                target: job.item.target,
                                id: job.item.id,
                                metadata: job.item.metadata,
                                status: BatchStatus::Timeout,
                                report: None,
                                error: Some(format!("Scan timed out after {}s", limit.as_secs())),
                                elapsed_ms: started.elapsed().as_millis() as u64,
                            },
                        },
                        None => match scan_fut.await {
                            Ok(report) => {
                                if let (Some(cache), Some(key)) =
                                    (cache.as_ref(), job.cache_key.as_deref())
                                {
                                    cache.store(key, &report);
                                }
                                BatchOutcome {
                                    target: job.item.target,
                                    id: job.item.id,
                                    metadata: job.item.metadata,
                                    status: BatchStatus::Ok,
                                    report: Some(report),
                                    error: None,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                }
                            }
                            Err(err) => BatchOutcome {
                                target: job.item.target,
                                id: job.item.id,
                                metadata: job.item.metadata,
                                status: BatchStatus::Error,
                                report: None,
                                error: Some(format!("{err:#}")),
                                elapsed_ms: started.elapsed().as_millis() as u64,
                            },
                        },
                    };
                    let _ = tx.send(outcome);
                }));
            }
            drop(tx);

            while let Some(outcome) = rx.recv().await {
                record_outcome(&mut summary, &outcome);
                on_outcome(&outcome);
            }
            for handle in handles {
                let _ = handle.await;
            }
        }

        summary.wall_ms = batch_started.elapsed().as_millis() as u64;
        summary
    }
}

fn record_outcome(summary: &mut BatchSummary, outcome: &BatchOutcome) {
    match outcome.status {
        BatchStatus::Ok => {
            summary.succeeded += 1;
            if let Some(report) = &outcome.report {
                if report.cache_hit {
                    summary.cache_hits += 1;
                }
                *summary
                    .verdict_counts
                    .entry(report.verdict.to_string())
                    .or_insert(0) += 1;
            }
        }
        BatchStatus::Error => summary.failed += 1,
        BatchStatus::Timeout => summary.timed_out += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_binary::BinaryScanConfig;
    use antibluff_fetch::FetchConfig;
    use antibluff_llm::LlmConfig;

    fn offline_pipeline(cache_dir: &Path) -> Arc<ScanPipeline> {
        let fetch_cfg = FetchConfig {
            cache_dir: cache_dir.to_path_buf(),
            ..FetchConfig::default()
        };
        let binary_cfg = BinaryScanConfig {
            enable_ghidra: false,
            ..BinaryScanConfig::default()
        };
        let llm_cfg = LlmConfig::from_env_or_flags(true, None, None, None, None);
        Arc::new(ScanPipeline::new(fetch_cfg, binary_cfg, llm_cfg, None).unwrap())
    }

    fn write_clean_npm_pkg(root: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"1.0.0","main":"index.js"}}"#),
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), body).unwrap();
        dir
    }

    #[tokio::test]
    async fn execute_batch_scans_in_parallel_and_hits_sharded_report_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        let pkg_a = write_clean_npm_pkg(tmp.path(), "pkg-a", "export const a = 1;\n");
        let pkg_b = write_clean_npm_pkg(tmp.path(), "pkg-b", "export const b = 2;\n");

        let pipeline = offline_pipeline(&cache_dir);
        let options = ScanOptions {
            enable_cve: false,
            enable_static: true,
            enable_binary: true,
            enable_ghidra: false,
            enable_llm: false,
            enable_registry_metadata: false,
            force_refresh: false,
            block_on_suspicious: true,
        };
        let batch_cfg = BatchConfig {
            concurrency: 2,
            timeout_secs: Some(30),
            use_report_cache: true,
            cache_shards: 2,
            prewarm_osv: false,
        };

        let targets = vec![
            BatchTarget {
                target: format!("npm:{}", pkg_a.display()),
                id: Some("a".to_string()),
                metadata: Some(json!({"label": "benign"})),
            },
            BatchTarget {
                target: format!("npm:{}", pkg_b.display()),
                id: Some("b".to_string()),
                metadata: Some(json!({"label": "benign"})),
            },
            BatchTarget {
                target: "npm:/definitely/not/a/real/path/for/batch-test".to_string(),
                id: Some("bad".to_string()),
                metadata: None,
            },
        ];

        // First run: cold cache, 2 ok + 1 fetch error (batch continues cleanly).
        let mut first_outcomes = Vec::new();
        let first_summary = pipeline
            .execute_batch(targets.clone(), &options, &batch_cfg, |o| {
                first_outcomes.push(o.clone())
            })
            .await;

        assert_eq!(first_summary.total, 3);
        assert_eq!(first_summary.succeeded, 2);
        assert_eq!(first_summary.failed, 1);
        assert_eq!(first_summary.cache_hits, 0);
        assert_eq!(first_outcomes.len(), 3);
        assert!(cache_dir.join("report-cache-shard-00.redb").exists());
        assert!(cache_dir.join("report-cache-shard-01.redb").exists());

        // Second run: same 2 local packages hit the shared report cache immediately.
        let ok_targets = vec![targets[0].clone(), targets[1].clone()];
        let mut second_outcomes = Vec::new();
        let second_summary = pipeline
            .execute_batch(ok_targets.clone(), &options, &batch_cfg, |o| {
                second_outcomes.push(o.clone())
            })
            .await;

        assert_eq!(second_summary.total, 2);
        assert_eq!(second_summary.succeeded, 2);
        assert_eq!(second_summary.cache_hits, 2);
        assert!(second_outcomes
            .iter()
            .all(|o| o.report.as_ref().is_some_and(|r| r.cache_hit)));

        // Editing a local file invalidates its report cache key automatically.
        std::fs::write(pkg_a.join("index.js"), "export const a = 42;\n// changed\n").unwrap();
        let mut third_outcomes = Vec::new();
        let third_summary = pipeline
            .execute_batch(ok_targets, &options, &batch_cfg, |o| {
                third_outcomes.push(o.clone())
            })
            .await;
        assert_eq!(third_summary.succeeded, 2);
        assert_eq!(third_summary.cache_hits, 1);
    }
}
