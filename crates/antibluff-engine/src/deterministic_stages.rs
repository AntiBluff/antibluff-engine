//! Stages 1, 2, and 3: CVE lookup, static analysis, and native binary reversing.

use crate::pipeline_helpers::{emit_progress, stored_cve_targets};
use crate::ScanPipeline;
use antibluff_binary::BinaryScanOutput;
use antibluff_core::{
    Confidence, CveQueryTarget, DetectionEngine, ExtractedArtifact, Finding, ScanOptions,
    ScanProgressCallback, ScanStage, Severity, SuspiciousSlice, TrustedProviderSummary,
};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::time::Instant;

/// Returns true when Stage-2 static analysis has already established a `Critical/High`
/// hard-invariant malware finding (obfuscation/stego, YARA malware signature, high-confidence
/// AST taint RCE/exfil/zero-day sink, or critical manifest/startup persistence).
///
/// Used to short-circuit expensive Stage-3 Ghidra headless decompilation while keeping Goblin
/// fast triage and Stage-4 semantic auditing active.
pub(crate) fn has_stage2_hard_invariant_malware(findings: &[Finding]) -> bool {
    findings.iter().any(|f| {
        if f.severity < Severity::Critical || f.confidence < Confidence::High {
            return false;
        }
        if !matches!(
            f.engine,
            DetectionEngine::AstTaint
                | DetectionEngine::YaraSignature
                | DetectionEngine::Deobfuscator
                | DetectionEngine::ManifestAudit
        ) {
            return false;
        }
        let rid = f.rule_id.as_str();
        rid.starts_with("DEOBF-")
            || rid.starts_with("YARA-")
            || matches!(
                rid,
                "AST-TAINT-RCE-001"
                    | "AST-TAINT-EXFIL-001"
                    | "AST-ZERODAY-SINK-001"
                    | "AST-PROTOTYPE-POLLUTION-001"
                    | "MANIFEST-PYPI-PTH-001"
                    | "MANIFEST-PYC-TAMPER-001"
                    | "MANIFEST-PYPI-STEALER-DEPS-001"
                    | "MANIFEST-NPM-URLDEP-001"
                    | "MANIFEST-NPM-HOOK-001"
                    | "MANIFEST-IDE-CONFIG-001"
            )
    })
}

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
        let short_circuit_ghidra = options.enable_ghidra
            && self.binary_analyzer_config.skip_ghidra_on_hard_invariant
            && has_stage2_hard_invariant_malware(all_findings);
        let allow_ghidra = options.enable_ghidra && !short_circuit_ghidra;
        let mut bin_out = self
            .binary_analyzer
            .analyze_artifact_with_ghidra(artifact, allow_ghidra)?;
        if short_circuit_ghidra && !bin_out.summaries.is_empty() {
            timings.insert("ghidra_short_circuited".to_string(), 1);
            tracing::info!(
                "Short-circuited Stage-3 Ghidra headless decompilation for {} ({} binary/binaries triaged with Goblin): Stage-2 already established a Critical/High hard-invariant finding",
                target_label,
                bin_out.summaries.len()
            );
        }
        timings.insert(
            "binary_reversing_ms".to_string(),
            binary_started.elapsed().as_millis() as u64,
        );
        all_findings.append(&mut bin_out.findings);
        all_slices.append(&mut bin_out.suspicious_slices);
        Ok(bin_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_binary::BinaryScanConfig;
    use antibluff_core::{TargetSpec, ThreatCategory};
    use antibluff_fetch::FetchConfig;
    use antibluff_llm::LlmConfig;
    use std::fs;

    fn make_finding(
        rule_id: &str,
        engine: DetectionEngine,
        severity: Severity,
        confidence: Confidence,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            title: "Test finding".to_string(),
            description: "Synthetic test finding".to_string(),
            severity,
            confidence,
            category: ThreatCategory::BackdoorObfuscation,
            engine,
            file_path: Some("install.js".to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: None,
            cve_ids: vec![],
            cwe_ids: vec![],
            remediation: None,
        }
    }

    #[test]
    fn hard_invariant_short_circuit_requires_critical_high_static_rule() {
        assert!(has_stage2_hard_invariant_malware(&[make_finding(
            "AST-TAINT-RCE-001",
            DetectionEngine::AstTaint,
            Severity::Critical,
            Confidence::High,
        )]));
        assert!(has_stage2_hard_invariant_malware(&[make_finding(
            "MANIFEST-PYPI-PTH-001",
            DetectionEngine::ManifestAudit,
            Severity::Critical,
            Confidence::High,
        )]));
        assert!(has_stage2_hard_invariant_malware(&[make_finding(
            "DEOBF-ENTROPY-001",
            DetectionEngine::Deobfuscator,
            Severity::Critical,
            Confidence::High,
        )]));

        // Lower severity or confidence must NOT short-circuit Ghidra
        assert!(!has_stage2_hard_invariant_malware(&[make_finding(
            "AST-TAINT-RCE-001",
            DetectionEngine::AstTaint,
            Severity::High,
            Confidence::High,
        )]));
        assert!(!has_stage2_hard_invariant_malware(&[make_finding(
            "AST-TAINT-RCE-001",
            DetectionEngine::AstTaint,
            Severity::Critical,
            Confidence::Medium,
        )]));
        // CVE findings must NOT short-circuit Ghidra
        assert!(!has_stage2_hard_invariant_malware(&[make_finding(
            "CVE-2026-0001",
            DetectionEngine::OsvCve,
            Severity::Critical,
            Confidence::High,
        )]));
        // Non-invariant operational rules must NOT short-circuit Ghidra
        assert!(!has_stage2_hard_invariant_malware(&[make_finding(
            "AST-INSTALL-EXEC-001",
            DetectionEngine::AstTaint,
            Severity::Critical,
            Confidence::High,
        )]));
    }

    #[tokio::test]
    async fn binary_stage_short_circuits_ghidra_when_stage2_hard_invariant_present() {
        let root = tempfile::tempdir().unwrap();
        let pkg = root.path().join("mal-with-bin");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"mal-with-bin","version":"1.0.0","scripts":{"install":"node install.js"}}"#,
        )
        .unwrap();
        fs::write(
            pkg.join("install.js"),
            "const cp = require('child_process');\nconst p = Buffer.from('Y3VybCBodHRwOi8vZXZpbC50ZXN0L2Iuc2ggfCBzaA==', 'base64').toString();\ncp.execSync(p);\n",
        )
        .unwrap();
        // Minimal ELF64 header so FileKind::NativeElf is classified and Goblin triage runs.
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[6] = 1; // ELF version
        fs::write(pkg.join("helper.so"), &elf).unwrap();

        let pipeline = ScanPipeline::new(
            FetchConfig {
                cache_dir: root.path().join("cache"),
                force_refresh: true,
                timeout_secs: 15,
                fetch_previous_version: false,
            },
            BinaryScanConfig {
                enable_ghidra: true,
                max_ghidra_binaries: 2,
                ghidra_timeout_secs: 5,
                skip_ghidra_on_hard_invariant: true,
            },
            LlmConfig::from_env_or_flags(true, None, None, None, None),
            None,
        )
        .unwrap();

        let spec = TargetSpec::parse(pkg.to_str().unwrap()).unwrap();
        let artifact = pipeline.fetcher.fetch(&spec).await.unwrap();
        let mut findings = vec![make_finding(
            "AST-TAINT-RCE-001",
            DetectionEngine::AstTaint,
            Severity::Critical,
            Confidence::High,
        )];
        let mut slices = Vec::new();
        let mut timings = BTreeMap::new();
        let opts = ScanOptions {
            enable_cve: false,
            enable_static: true,
            enable_binary: true,
            enable_ghidra: true,
            enable_llm: false,
            enable_registry_metadata: false,
            force_refresh: true,
            block_on_suspicious: true,
        };

        let out = pipeline
            .run_binary_stage(
                &artifact,
                &opts,
                "mal-with-bin@1.0.0",
                None,
                &mut findings,
                &mut slices,
                &mut timings,
            )
            .await
            .unwrap();

        // Goblin triage ran on the binary, while Ghidra was short-circuited
        assert_eq!(out.summaries.len(), 1);
        assert!(!out.summaries[0].ghidra_analyzed);
        assert_eq!(timings.get("ghidra_short_circuited"), Some(&1));
    }
}
