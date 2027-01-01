//! End-to-end scan execution across Stages 0 through 4.

use crate::pipeline_helpers::{
    emit_progress, enrich_local_registry_metadata, ensure_registry_deliverables,
    stamp_finding_file_kinds,
};
use crate::referenced_comfyui::merge_model_usage;
use crate::semantic_stage::SemanticStageInput;
use crate::{curated, ScanPipeline, ENGINE_VERSION};
use antibluff_core::{
    CpuTimeSample, Finding, ScanOptions, ScanProgressCallback, ScanReport, ScanStage, ScanUsage,
    SuspiciousSlice, TargetSpec,
};
use anyhow::Result;
use chrono::Utc;
use std::collections::BTreeMap;
use std::time::Instant;

impl ScanPipeline {
    pub(crate) async fn run_pipeline(
        &self,
        spec: &TargetSpec,
        options: &ScanOptions,
        on_progress: Option<&ScanProgressCallback>,
    ) -> Result<ScanReport> {
        let started = Instant::now();
        let cpu_started = CpuTimeSample::now();
        let mut timings: BTreeMap<String, u64> = BTreeMap::new();
        let mut usage = ScanUsage::default();

        emit_progress(
            on_progress,
            ScanStage::Fetching,
            10,
            format!("Fetching and unpacking target {}", spec.raw_input),
            Some(spec.name.clone()),
            0,
        );

        // Stage 0: Fetch & safely unpack artifact
        let fetch_started = Instant::now();
        let mut artifact = self.fetcher.fetch(spec).await?;
        timings.insert(
            "fetch_ms".to_string(),
            fetch_started.elapsed().as_millis() as u64,
        );
        let target_label = format!("{}@{}", artifact.resolved_name, artifact.resolved_version);

        ensure_registry_deliverables(spec, &artifact, &target_label)?;

        if spec.local_path.is_some() && options.enable_registry_metadata && options.enable_static {
            enrich_local_registry_metadata(&self.fetcher, spec, &mut artifact, &mut timings).await;
        }

        let mut all_findings: Vec<Finding> = Vec::new();
        let mut all_slices: Vec<SuspiciousSlice> = Vec::new();

        // Stages 1 & 2: CVE lookup + static analysis
        let mut cve_static = self
            .run_cve_and_static_stages(
                &artifact,
                options,
                &target_label,
                on_progress,
                &mut all_findings,
                &mut all_slices,
                &mut timings,
            )
            .await?;

        // Stage 3: Native binary reversing
        let bin_out = self
            .run_binary_stage(
                &artifact,
                options,
                &target_label,
                on_progress,
                &mut all_findings,
                &mut all_slices,
                &mut timings,
            )
            .await?;

        self.reconcile_post_binary_trusted_provider(
            &artifact,
            &target_label,
            cve_static.trusted_provider.is_some(),
            &mut all_findings,
            &mut cve_static.trusted_provider_deescalations,
            &mut timings,
        );

        // Stage 3b: Registry provenance & release diffing
        if options.enable_static {
            self.run_provenance_stage(
                &artifact,
                options,
                &target_label,
                cve_static.trusted_provider.is_some(),
                on_progress,
                &mut all_findings,
                &mut cve_static.trusted_provider_deescalations,
                &mut timings,
            )
            .await;
        }

        let provenance_takeover = self.reconcile_post_provenance_trusted_provider(
            &artifact,
            &target_label,
            cve_static.trusted_provider.is_some(),
            &mut all_findings,
            &mut cve_static.trusted_provider_deescalations,
            &mut timings,
        );

        stamp_finding_file_kinds(&mut all_findings, &artifact);

        if curated::is_verified_homebrew_core(spec, &artifact) {
            let lowered = curated::deescalate_homebrew_core(&mut all_findings);
            timings.insert("homebrew_core_deescalated".to_string(), lowered as u64);
            if lowered > 0 {
                tracing::info!(
                    "{} is an official homebrew-core formula with a verified bottle: {} heuristic finding(s) lowered to Low confidence",
                    target_label,
                    lowered
                );
            }
        }

        // Stage 4: Semantic audit on the primary artifact
        let mut slices_count = all_slices.len();
        let trusted_summary = if provenance_takeover {
            None
        } else {
            cve_static.trusted_provider.as_ref().map(|tp| {
                format!(
                    "YES ({} | identity={} | proof={})",
                    tp.provider_name, tp.matched_identity, tp.verification_proof
                )
            })
        };
        let mut llm_used = self
            .run_semantic_stage(
                SemanticStageInput {
                    spec,
                    artifact: &artifact,
                    options,
                    trusted_summary: trusted_summary.as_deref(),
                    all_slices: &all_slices,
                    target_label: &target_label,
                    on_progress,
                },
                &mut all_findings,
                &mut timings,
                &mut usage,
            )
            .await;

        // Referenced ComfyUI custom-node packs & sub-workflows (full Stages 0-4 per target)
        let mut binaries = bin_out.summaries;
        if options.enable_static {
            let mut ref_out = self
                .scan_referenced_comfyui_targets(&artifact, options, on_progress)
                .await;
            all_findings.append(&mut ref_out.findings);
            binaries.append(&mut ref_out.binaries);
            slices_count += ref_out.slices_count;
            llm_used |= ref_out.llm_used;
            merge_model_usage(&mut usage.jev, ref_out.usage.jev);
            merge_model_usage(&mut usage.llm, ref_out.usage.llm);
            merge_model_usage(&mut usage.agent, ref_out.usage.agent);
        }

        all_findings.sort_by_key(|a| std::cmp::Reverse(a.severity));
        let (risk_score, verdict) = ScanReport::compute_score_and_verdict(&all_findings);

        emit_progress(
            on_progress,
            ScanStage::Completed,
            100,
            format!(
                "Completed scan of {} -> verdict {} (score {}/100)",
                target_label, verdict, risk_score
            ),
            Some(target_label.clone()),
            all_findings.len(),
        );

        let wall_ms = started.elapsed().as_millis() as u64;
        timings.insert("total_ms".to_string(), wall_ms);
        usage.cpu_ms = CpuTimeSample::now().consumed_since(cpu_started);
        usage.wall_ms = wall_ms;
        tracing::info!(
            "scan timings {} {}",
            target_label,
            timings
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ")
        );

        Ok(ScanReport {
            scanned_at: Utc::now(),
            target: spec.clone(),
            resolved_name: artifact.resolved_name,
            resolved_version: artifact.resolved_version,
            archive_sha256: artifact.archive_sha256,
            files_scanned: artifact.files.len(),
            risk_score,
            verdict,
            findings: all_findings,
            binaries,
            suspicious_slices_analyzed: slices_count,
            llm_auditor_used: llm_used,
            llm_provider: self.auditor_description(),
            engine_version: ENGINE_VERSION.to_string(),
            cache_hit: false,
            timings,
            cve_targets: cve_static.stored_cve_targets,
            trusted_provider: cve_static.trusted_provider,
            usage: Some(usage),
        })
    }
}
