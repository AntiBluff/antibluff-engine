//! Stages 1, 2, and 3: CVE lookup, static analysis, and native binary reversing.

use crate::pipeline_helpers::{emit_progress, stored_cve_targets};
use crate::ScanPipeline;
use antibluff_binary::{BinaryAnalyzer, BinaryScanConfig, BinaryScanOutput};
use antibluff_core::{
    CveQueryTarget, ExtractedArtifact, Finding, ScanOptions, ScanProgressCallback, ScanStage,
    SuspiciousSlice, TrustedProviderSummary,
};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::time::Instant;

pub(crate) struct CveStaticOutput {
    pub(crate) stored_cve_targets: Vec<CveQueryTarget>,
    pub(crate) trusted_provider: Option<TrustedProviderSummary>,
}

impl ScanPipeline {
    /// Stages 1 and 2 run together: CVE lookup is network, static analysis is CPU, and neither
    /// reads the other's output. Findings are appended CVE-then-static for stable ordering.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_cve_and_static_stages(
        &self,
        artifact: &ExtractedArtifact,
        options: &ScanOptions,
        target_label: &str,
        on_progress: Option<&ScanProgressCallback>,
        all_findings: &mut Vec<Finding>,
        all_slices: &mut Vec<SuspiciousSlice>,
        timings: &mut BTreeMap<String, u64>,
    ) -> Result<CveStaticOutput> {
        if options.enable_cve {
            emit_progress(
                on_progress,
                ScanStage::CveLookup,
                30,
                format!("Checking known CVEs & advisories for {}", target_label),
                Some(target_label.to_string()),
                all_findings.len(),
            );
        }
        if options.enable_static {
            emit_progress(
                on_progress,
                ScanStage::StaticAnalysis,
                60,
                format!(
                    "Running static AST taint, YARA & manifest audit ({} files)",
                    artifact.files.len()
                ),
                Some(target_label.to_string()),
                all_findings.len(),
            );
        }
        tokio::task::yield_now().await;

        let enable_cve = options.enable_cve;
        let stored_cve_targets = if enable_cve {
            stored_cve_targets(artifact)
        } else {
            Vec::new()
        };
        let cve_task = if enable_cve {
            let cve_scanner = self.cve_scanner.clone();
            let cve_artifact = artifact.clone();
            let label = target_label.to_string();
            Some(tokio::spawn(async move {
                let stage_started = Instant::now();
                let findings = cve_scanner
                    .scan_artifact(&cve_artifact)
                    .await
                    .unwrap_or_else(|err| {
                        tracing::warn!("CVE lookup failed for {label}: {err:#}");
                        Vec::new()
                    });
                (findings, stage_started.elapsed().as_millis() as u64)
            }))
        } else {
            None
        };

        let static_task = if options.enable_static {
            let static_analyzer = self.static_analyzer.clone();
            let static_artifact = artifact.clone();
            Some(tokio::task::spawn_blocking(move || {
                let stage_started = Instant::now();
                let output = static_analyzer.analyze_artifact(&static_artifact);
                (output, stage_started.elapsed().as_millis() as u64)
            }))
        } else {
            None
        };

        if let Some(task) = cve_task {
            let (cve_findings, cve_ms) = task.await.context("CVE lookup task failed")?;
            timings.insert("cve_lookup_ms".to_string(), cve_ms);
            all_findings.extend(cve_findings);
        }

        let mut trusted_provider = None;
        if let Some(task) = static_task {
            let (mut static_out, static_ms) = task.await.context("static analysis task failed")?;
            timings.insert("static_analysis_ms".to_string(), static_ms);
            timings.insert(
                "static_file_cache_hits".to_string(),
                static_out.file_cache_hits as u64,
            );
            timings.insert(
                "static_file_cache_misses".to_string(),
                static_out.file_cache_misses as u64,
            );
            trusted_provider = static_out
                .trusted_provider
                .map(|tp| TrustedProviderSummary {
                    provider_name: tp.provider_name,
                    matched_identity: tp.matched_identity,
                    verification_proof: tp.verification_proof,
                });
            all_findings.append(&mut static_out.findings);
            all_slices.append(&mut static_out.suspicious_slices);
        }

        Ok(CveStaticOutput {
            stored_cve_targets,
            trusted_provider,
        })
    }

    /// Stage 3: Native Binary Reversing (Goblin Triage + Selective Ghidra Headless).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_binary_stage(
        &self,
        artifact: &ExtractedArtifact,
        options: &ScanOptions,
        target_label: &str,
        on_progress: Option<&ScanProgressCallback>,
        all_findings: &mut Vec<Finding>,
        all_slices: &mut Vec<SuspiciousSlice>,
        timings: &mut BTreeMap<String, u64>,
    ) -> Result<BinaryScanOutput> {
        if !options.enable_binary {
            return Ok(BinaryScanOutput::default());
        }
        emit_progress(
            on_progress,
            ScanStage::BinaryReversing,
            80,
            format!("Analyzing native binaries in {}", target_label),
            Some(target_label.to_string()),
            all_findings.len(),
        );
        tokio::task::yield_now().await;
        let binary_started = Instant::now();
        let mut bin_out = if options.enable_ghidra {
            self.binary_analyzer.analyze_artifact(artifact)?
        } else {
            BinaryAnalyzer::with_cache_dir(
                BinaryScanConfig {
                    enable_ghidra: false,
                    ..self.binary_analyzer_config.clone()
                },
                &self.fetcher.config().cache_dir,
            )
            .analyze_artifact(artifact)?
        };
        timings.insert(
            "binary_reversing_ms".to_string(),
            binary_started.elapsed().as_millis() as u64,
        );
        all_findings.append(&mut bin_out.findings);
        all_slices.append(&mut bin_out.suspicious_slices);
        Ok(bin_out)
    }
}
