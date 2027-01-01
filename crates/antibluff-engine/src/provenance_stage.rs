//! Stage 3b: registry provenance and release diffing against previous and established releases.

use crate::pipeline_helpers::emit_progress;
use crate::ScanPipeline;
use antibluff_binary::{BinaryAnalyzer, BinaryScanConfig};
use antibluff_core::{ExtractedArtifact, Finding, ScanOptions, ScanProgressCallback, ScanStage};
use chrono::Utc;
use std::collections::BTreeMap;
use std::time::Instant;

impl ScanPipeline {
    fn analyze_comparison_release(
        &self,
        release: &ExtractedArtifact,
        enable_binary: bool,
    ) -> Vec<Finding> {
        let mut static_out = self.static_analyzer.analyze_artifact(release);
        let mut findings = static_out.findings;
        if enable_binary {
            let triage_only = BinaryAnalyzer::with_cache_dir(
                BinaryScanConfig {
                    enable_ghidra: false,
                    ..self.binary_analyzer_config.clone()
                },
                &self.fetcher.config().cache_dir,
            );
            match triage_only.analyze_artifact(release) {
                Ok(mut bin) => {
                    findings.append(&mut bin.findings);
                    if static_out.trusted_provider.is_some() {
                        antibluff_static::trusted_providers::reconcile_trusted_provider_post_binary(
                            release,
                            &mut findings,
                            &mut static_out.trusted_provider_deescalations,
                        );
                    }
                }
                Err(err) => tracing::warn!(
                    "Comparison release binary triage failed for {}@{}: {err:#}",
                    release.resolved_name,
                    release.resolved_version
                ),
            }
        }
        findings
    }

    /// Stage 3b: registry provenance. Metadata-only signals first (new package, publisher
    /// change, install hook introduced), then a diff against the previous release and
    /// established release: strong indicators that appeared in this release's changed files
    /// corroborate, while findings an established previous release already carried in unchanged
    /// files are downgraded.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_provenance_stage(
        &self,
        artifact: &ExtractedArtifact,
        options: &ScanOptions,
        target_label: &str,
        has_trusted_provider: bool,
        on_progress: Option<&ScanProgressCallback>,
        all_findings: &mut Vec<Finding>,
        deescalations: &mut Vec<antibluff_static::trusted_providers::TrustedProviderDeescalation>,
        timings: &mut BTreeMap<String, u64>,
    ) {
        let provenance_started = Instant::now();
        let now = Utc::now();
        let mut provenance_findings =
            antibluff_static::provenance::analyze_registry_provenance(artifact, all_findings, now);

        // If metadata-only provenance flags an unattested takeover on a trusted provider,
        // restore Stage-2/Stage-3 Layer-2 de-escalations immediately so the release-diff gate
        // below sees the restored strong findings and fetches the previous tarball.
        if has_trusted_provider {
            let mid =
                antibluff_static::trusted_providers::reconcile_trusted_provider_mid_provenance(
                    artifact,
                    all_findings,
                    &mut provenance_findings,
                    deescalations,
                );
            if mid.findings_restored > 0 {
                *timings
                    .entry("trusted_provider_provenance_restored".to_string())
                    .or_insert(0) += mid.findings_restored as u64;
                tracing::warn!(
                    "{} tripped trusted-provider Layer 1 on Stage 3b registry metadata: restored {} Layer-2 finding(s) before release diffing and upgraded {} provenance finding(s)",
                    target_label,
                    mid.findings_restored,
                    mid.provenance_upgraded
                );
            }
        }

        // The release diff only emits or downgrades strong findings. With none, fetching the
        // previous tarball cannot change the report.
        if antibluff_static::provenance::release_diff_can_change_report(all_findings) {
            match self.fetcher.fetch_previous_version(artifact).await {
                Ok(Some(previous)) => {
                    emit_progress(
                        on_progress,
                        ScanStage::StaticAnalysis,
                        85,
                        format!(
                            "Diffing against previous release {}@{}",
                            previous.resolved_name, previous.resolved_version
                        ),
                        Some(target_label.to_string()),
                        all_findings.len(),
                    );
                    tokio::task::yield_now().await;
                    let previous_findings =
                        self.analyze_comparison_release(&previous, options.enable_binary);
                    let mut diff = antibluff_static::provenance::analyze_release_diff(
                        artifact,
                        &previous,
                        all_findings,
                        &previous_findings,
                        now,
                    );
                    tracing::info!(
                        "Provenance diff vs {}: +{} ~{} -{} files, {} finding(s) introduced, {} long-standing finding(s) downgraded",
                        previous.resolved_version,
                        diff.added_files,
                        diff.modified_files,
                        diff.removed_files,
                        diff.findings.len(),
                        diff.suppressed
                    );
                    provenance_findings.append(&mut diff.findings);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!("Previous release unavailable for provenance diff: {:#}", e);
                }
            }
        }

        // A package that ships every week never has a month-old previous release. What is
        // still strong is compared with the established release: the newest one that has
        // been public for a month. The fetcher records it only when it is not the previous
        // release.
        if antibluff_static::provenance::release_diff_can_change_report(all_findings) {
            match self.fetcher.fetch_established_version(artifact).await {
                Ok(Some(established)) => {
                    let established_findings =
                        self.analyze_comparison_release(&established, options.enable_binary);
                    let published_at = artifact
                        .metadata
                        .get("established_published_at")
                        .and_then(|v| v.as_str())
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                        .map(|d| d.with_timezone(&Utc));
                    let lowered = antibluff_static::provenance::suppress_long_standing(
                        artifact,
                        &established,
                        published_at,
                        all_findings,
                        &established_findings,
                        now,
                    );
                    tracing::info!(
                        "Provenance vs established release {}: {} long-standing finding(s) downgraded",
                        established.resolved_version,
                        lowered
                    );
                    timings.insert(
                        "established_release_deescalated".to_string(),
                        lowered as u64,
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        "Established release unavailable for provenance diff: {:#}",
                        e
                    );
                }
            }
        }

        // An empty shell under a name with real history is a deprecated stub, not a squat.
        let publisher_changed = provenance_findings
            .iter()
            .any(|f| f.rule_id == "PROVENANCE-PUBLISHER-CHANGE-001");
        if !publisher_changed {
            let lowered = antibluff_static::provenance::deescalate_established_placeholders(
                artifact,
                all_findings,
                now,
            );
            if lowered > 0 {
                timings.insert("established_name_deescalated".to_string(), lowered as u64);
            }
            let verified_lowered =
                antibluff_static::provenance::deescalate_verified_year_old_release(
                    artifact,
                    all_findings,
                    now,
                );
            if verified_lowered > 0 {
                timings.insert(
                    "verified_year_old_release_deescalated".to_string(),
                    verified_lowered as u64,
                );
            }
        }

        timings.insert(
            "provenance_ms".to_string(),
            provenance_started.elapsed().as_millis() as u64,
        );
        all_findings.append(&mut provenance_findings);

        // A publisher change or a new hook was graded strong next to a behavioural finding.
        // The comparisons above may have lowered that finding as something an established
        // release already had; then nothing in this release backs the change any more.
        let regraded =
            antibluff_static::provenance::recheck_behavioural_corroboration(all_findings);
        if regraded > 0 {
            timings.insert("provenance_regraded".to_string(), regraded as u64);
        }
    }
}
