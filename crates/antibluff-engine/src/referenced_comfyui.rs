//! Fetch and full-cycle scan (Stages 0-4) of external custom-node packs and sub-workflows
//! referenced by a ComfyUI workflow.

use crate::pipeline_helpers::stamp_finding_file_kinds;
use crate::semantic_stage::SemanticStageInput;
use crate::ScanPipeline;
use antibluff_core::{
    BinaryAnalysisSummary, Confidence, DetectionEngine, ExtractedArtifact, Finding, ModelUsage,
    ScanOptions, ScanProgressCallback, ScanUsage, Severity, TargetSpec, ThreatCategory,
};
use antibluff_static::plugins::comfyui::{
    extract_comfyui_referenced_targets, is_comfyui_artifact, ComfyReferencedKind,
    ComfyReferencedTarget,
};
use std::collections::BTreeMap;

pub(crate) struct ReferencedComfyMerge {
    pub(crate) findings: Vec<Finding>,
    pub(crate) binaries: Vec<BinaryAnalysisSummary>,
    pub(crate) slices_count: usize,
    pub(crate) llm_used: bool,
    pub(crate) usage: ScanUsage,
}

impl ScanPipeline {
    /// For ComfyUI workflows (not custom-node packs themselves, whose `example_workflows/` can
    /// reference dozens of unrelated packs), fetch and run full Stages 0-4 scans on directly
    /// referenced custom-node packs and sub-workflows (1 hop deep).
    pub(crate) async fn scan_referenced_comfyui_targets(
        &self,
        artifact: &ExtractedArtifact,
        options: &ScanOptions,
        on_progress: Option<&ScanProgressCallback>,
    ) -> ReferencedComfyMerge {
        let mut merged = ReferencedComfyMerge {
            findings: Vec::new(),
            binaries: Vec::new(),
            slices_count: 0,
            llm_used: false,
            usage: ScanUsage::default(),
        };
        if !options.enable_static || is_comfyui_artifact(artifact) {
            return merged;
        }
        let targets = extract_comfyui_referenced_targets(artifact);
        if targets.is_empty() {
            return merged;
        }

        for target in targets {
            let is_remote = !matches!(target.kind, ComfyReferencedKind::LocalWorkflowFile);
            if is_remote && !options.enable_registry_metadata {
                continue;
            }
            let Ok(spec) = TargetSpec::parse(&target.target_spec) else {
                continue;
            };
            match self
                .scan_single_referenced_comfy_target(&spec, &target, options, on_progress)
                .await
            {
                Ok(mut out) => {
                    merged.findings.append(&mut out.findings);
                    merged.binaries.append(&mut out.binaries);
                    merged.slices_count += out.slices_count;
                    merged.llm_used |= out.llm_used;
                    merge_model_usage(&mut merged.usage.jev, out.usage.jev);
                    merge_model_usage(&mut merged.usage.llm, out.usage.llm);
                    merge_model_usage(&mut merged.usage.agent, out.usage.agent);
                }
                Err(err) => {
                    tracing::warn!(
                        "Failed to scan referenced ComfyUI target '{}': {err:#}",
                        target.label
                    );
                    merged.findings.push(Finding {
                        rule_id: "COMFYUI-CUSTOM-NODE-RISK-001".to_string(),
                        title: format!(
                            "Referenced ComfyUI Target '{}' Could Not Be Fetched",
                            target.label
                        ),
                        description: format!(
                            "Could not fetch referenced ComfyUI target '{}' ({}): {err:#}. Audit it manually before running this workflow.",
                            target.label, target.target_spec
                        ),
                        severity: Severity::Info,
                        confidence: Confidence::Low,
                        category: ThreatCategory::SupplyChainProvenance,
                        engine: DetectionEngine::ManifestAudit,
                        file_path: Some(format!("referenced:{}", target.label)),
                        file_kind: None,
                        start_line: None,
                        end_line: None,
                        evidence_snippet: Some(target.target_spec.clone()),
                        cve_ids: vec![],
                        cwe_ids: vec![],
                        remediation: Some(
                            "Re-scan with network access or scan the referenced pack/workflow locally."
                                .to_string(),
                        ),
                    });
                }
            }
        }
        merged
    }

    async fn scan_single_referenced_comfy_target(
        &self,
        spec: &TargetSpec,
        ref_target: &ComfyReferencedTarget,
        options: &ScanOptions,
        on_progress: Option<&ScanProgressCallback>,
    ) -> anyhow::Result<ReferencedComfyMerge> {
        let ref_artifact = self.fetcher.fetch(spec).await?;
        let label = format!(
            "{}@{}",
            ref_artifact.resolved_name, ref_artifact.resolved_version
        );
        let mut ref_findings = Vec::new();
        let mut ref_slices = Vec::new();
        let mut ref_timings = BTreeMap::new();
        let mut ref_usage = ScanUsage::default();

        let mut cve_static = self
            .run_cve_and_static_stages(
                &ref_artifact,
                options,
                &label,
                on_progress,
                &mut ref_findings,
                &mut ref_slices,
                &mut ref_timings,
            )
            .await?;
        let bin_out = self
            .run_binary_stage(
                &ref_artifact,
                options,
                &label,
                on_progress,
                &mut ref_findings,
                &mut ref_slices,
                &mut ref_timings,
            )
            .await?;
        self.reconcile_post_binary_trusted_provider(
            &ref_artifact,
            &label,
            cve_static.trusted_provider.is_some(),
            &mut ref_findings,
            &mut cve_static.trusted_provider_deescalations,
            &mut ref_timings,
        );
        self.run_provenance_stage(
            &ref_artifact,
            options,
            &label,
            cve_static.trusted_provider.is_some(),
            on_progress,
            &mut ref_findings,
            &mut cve_static.trusted_provider_deescalations,
            &mut ref_timings,
        )
        .await;
        let provenance_takeover = self.reconcile_post_provenance_trusted_provider(
            &ref_artifact,
            &label,
            cve_static.trusted_provider.is_some(),
            &mut ref_findings,
            &mut cve_static.trusted_provider_deescalations,
            &mut ref_timings,
        );
        stamp_finding_file_kinds(&mut ref_findings, &ref_artifact);

        let is_repo = ref_target.kind == ComfyReferencedKind::CustomNodeRepo;
        ref_findings.retain(|f| {
            if is_repo && f.rule_id == "COMFYUI-CUSTOM-NODE-RISK-001" {
                let path_lower = f.file_path.as_deref().unwrap_or("").to_ascii_lowercase();
                if path_lower.contains("example_workflows/")
                    || path_lower.contains("/examples/")
                    || path_lower.starts_with("examples/")
                    || path_lower.contains("/tests/")
                    || path_lower.starts_with("tests/")
                {
                    return false;
                }
            }
            true
        });

        let slices_count = ref_slices.len();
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
        let llm_used = self
            .run_semantic_stage(
                SemanticStageInput {
                    spec,
                    artifact: &ref_artifact,
                    options,
                    trusted_summary: trusted_summary.as_deref(),
                    all_slices: &ref_slices,
                    target_label: &label,
                    on_progress,
                },
                &mut ref_findings,
                &mut ref_timings,
                &mut ref_usage,
            )
            .await;

        for f in &mut ref_findings {
            f.file_path = Some(match f.file_path.take() {
                Some(p) => format!("referenced:{}/{}", ref_target.label, p),
                None => format!("referenced:{}", ref_target.label),
            });
            f.description.push_str(&format!(
                " [from referenced ComfyUI target '{}']",
                ref_target.label
            ));
        }

        Ok(ReferencedComfyMerge {
            findings: ref_findings,
            binaries: bin_out.summaries,
            slices_count,
            llm_used,
            usage: ref_usage,
        })
    }
}

pub(crate) fn merge_model_usage(dst: &mut Option<ModelUsage>, src: Option<ModelUsage>) {
    let Some(s) = src else {
        return;
    };
    match dst {
        Some(d) => {
            d.requests += s.requests;
            d.input_tokens += s.input_tokens;
            d.output_tokens += s.output_tokens;
        }
        None => *dst = Some(s),
    }
}
