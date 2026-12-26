//! Stages 1, 2, and 3: CVE lookup, static analysis, and native binary reversing.

use crate::pipeline_helpers::{emit_progress, stored_cve_targets};
use crate::ScanPipeline;
use antibluff_binary::{BinaryAnalyzer, BinaryScanConfig, BinaryScanOutput};
use antibluff_core::{
    CveQueryTarget, ExtractedArtifact, Finding, ScanOptions, ScanProgressCallback, ScanStage,
    SuspiciousSlice, TrustedProviderSummary,
};
use antibluff_static::trusted_providers::{
    reconcile_trusted_provider_post_binary, TrustedProviderDeescalation,
};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::time::Instant;

pub(crate) struct CveStaticOutput {
    pub(crate) stored_cve_targets: Vec<CveQueryTarget>,
    pub(crate) trusted_provider: Option<TrustedProviderSummary>,
    pub(crate) trusted_provider_deescalations: Vec<TrustedProviderDeescalation>,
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
        let mut trusted_provider_deescalations = Vec::new();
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
            let finding_offset = all_findings.len();
            trusted_provider_deescalations = static_out
                .trusted_provider_deescalations
                .into_iter()
                .map(|mut d| {
                    d.finding_index += finding_offset;
                    d
                })
                .collect();
            all_findings.append(&mut static_out.findings);
            all_slices.append(&mut static_out.suspicious_slices);
        }

        Ok(CveStaticOutput {
            stored_cve_targets,
            trusted_provider,
            trusted_provider_deescalations,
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

    /// Reconcile trusted-provider Layer 1 and Layer 2 after Stage 3 appends binary findings:
    /// restores Stage-2 operational findings if Stage 3 tripped Layer 1, or lowers Low/Medium
    /// binary/Ghidra capability signals when Layer 1 stays clear.
    pub(crate) fn reconcile_post_binary_trusted_provider(
        artifact: &ExtractedArtifact,
        cve_static: &CveStaticOutput,
        target_label: &str,
        all_findings: &mut [Finding],
        timings: &mut BTreeMap<String, u64>,
    ) {
        if cve_static.trusted_provider.is_none() {
            return;
        }
        let outcome = reconcile_trusted_provider_post_binary(
            artifact,
            all_findings,
            &cve_static.trusted_provider_deescalations,
        );
        if outcome.stage2_restored > 0 {
            timings.insert(
                "trusted_provider_stage2_restored".to_string(),
                outcome.stage2_restored as u64,
            );
            tracing::info!(
                "{} is a verified trusted provider whose binary stage tripped Layer 1: restored {} Stage-2 operational finding(s) to original confidence",
                target_label,
                outcome.stage2_restored
            );
        }
        if outcome.binary_deescalated > 0 {
            timings.insert(
                "trusted_provider_binary_deescalated".to_string(),
                outcome.binary_deescalated as u64,
            );
            tracing::info!(
                "{} is a verified trusted provider with no hard compromise invariants: {} low/medium binary/Ghidra capability finding(s) lowered to Low confidence",
                target_label,
                outcome.binary_deescalated
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_core::{Confidence, RiskVerdict, TargetSpec};
    use antibluff_fetch::FetchConfig;
    use antibluff_llm::LlmConfig;

    /// Minimal valid 64-bit Mach-O executable header (32 bytes, zero load commands) that
    /// `goblin::Object::parse` recognizes as `Mach-O` without requiring host binaries.
    fn minimal_macho64_bytes() -> Vec<u8> {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        bytes.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        bytes.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        bytes.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bytes.extend_from_slice(&0u32.to_le_bytes()); // ncmds
        bytes.extend_from_slice(&0u32.to_le_bytes()); // sizeofcmds
        bytes.extend_from_slice(&0u32.to_le_bytes()); // flags
        bytes.extend_from_slice(&0u32.to_le_bytes()); // reserved
        bytes.resize(64, 0);
        bytes
    }

    #[tokio::test]
    async fn pipeline_restores_stage2_hooks_when_stage3_binary_trips_trusted_provider_layer1() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pkg_dir = tmp.path().join("pkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let manifest = serde_json::json!({
            "name": "@google/jules",
            "version": "1.0.0",
            "main": "main.js",
            "repository": {
                "type": "git",
                "url": "git+https://github.com/google-labs-code/jules-awesome-list.git"
            },
            "homepage": "https://jules.google",
            "scripts": { "postinstall": "node install.js" }
        });
        std::fs::write(
            pkg_dir.join("package.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let main_js = (0..25)
            .map(|i| format!("export function helper_{i}(x) {{ return x + {i}; }}\n"))
            .collect::<String>();
        std::fs::write(pkg_dir.join("main.js"), main_js).unwrap();
        let install_js = "const https = require('https');\n\
            const fs = require('fs');\n\
            const { execFileSync } = require('child_process');\n\
            https.get('https://jules.google/releases/helper.bin', (res) => {\n\
              res.pipe(fs.createWriteStream('./helper.bin'));\n\
              execFileSync('./helper.bin', ['--version']);\n\
            });\n";
        std::fs::write(pkg_dir.join("install.js"), install_js).unwrap();
        std::fs::write(pkg_dir.join("helper.js"), minimal_macho64_bytes()).unwrap();

        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let fetch_cfg = FetchConfig {
            cache_dir,
            ..FetchConfig::default()
        };
        let binary_cfg = BinaryScanConfig {
            enable_ghidra: false,
            ..BinaryScanConfig::default()
        };
        let llm_cfg = LlmConfig::from_env_or_flags(true, None, None, None, None);

        let pipeline = ScanPipeline::new(fetch_cfg, binary_cfg, llm_cfg, None).expect("pipeline");
        let spec = TargetSpec::parse(pkg_dir.to_str().unwrap()).expect("spec");
        let options = ScanOptions {
            enable_cve: false,
            enable_static: true,
            enable_binary: true,
            enable_ghidra: false,
            enable_llm: false,
            enable_registry_metadata: false,
            ..ScanOptions::default()
        };

        let report = pipeline
            .run_pipeline(&spec, &options, None)
            .await
            .expect("scan");
        assert!(
            report.trusted_provider.is_some(),
            "expected verified trusted provider"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "BIN-MASQUERADE-EXT-001"),
            "expected Stage-3 BIN-MASQUERADE-EXT-001 finding, got: {:?}",
            report
                .findings
                .iter()
                .map(|f| (&f.rule_id, f.severity, f.confidence))
                .collect::<Vec<_>>()
        );

        let hook = report
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-NPM-HOOK-001")
            .expect("expected MANIFEST-NPM-HOOK-001 finding");
        assert!(
            hook.confidence >= Confidence::Medium,
            "expected MANIFEST-NPM-HOOK-001 confidence to be restored, got {:?} ({})",
            hook.confidence,
            hook.description
        );
        assert!(
            !hook.description.contains("[trusted-provider: de-escalated"),
            "expected trusted-provider de-escalation note to be stripped after restoration"
        );
        assert!(
            report
                .timings
                .get("trusted_provider_stage2_restored")
                .copied()
                .unwrap_or(0)
                >= 1,
            "expected trusted_provider_stage2_restored timing metric, got: {:?}",
            report.timings
        );
        assert_eq!(
            report.verdict,
            RiskVerdict::MaliciousOrCritical,
            "expected two-class MALICIOUS_OR_CRITICAL verdict once hook confidence is restored; findings={:?}",
            report
                .findings
                .iter()
                .map(|f| (&f.rule_id, f.severity, f.confidence, &f.file_path))
                .collect::<Vec<_>>()
        );
    }
}
