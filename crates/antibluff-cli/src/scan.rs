use crate::cli::{CommonScanFlags, ScanArgs};
use crate::output::emit_reports;
use antibluff_binary::BinaryScanConfig;
use antibluff_core::{ScanOptions, TargetSpec};
use antibluff_engine::ScanPipeline;
use antibluff_fetch::FetchConfig;
use antibluff_llm::agent::AgentConfig;
use antibluff_llm::jev::JevConfig;
use antibluff_llm::LlmConfig;
use anyhow::Result;
use std::collections::BTreeSet;
use std::path::Path;

pub(crate) fn build_pipeline(
    flags: &CommonScanFlags,
    cache_dir: Option<&Path>,
) -> Result<ScanPipeline> {
    let mut fetch_cfg = FetchConfig {
        force_refresh: flags.force_refresh,
        ..FetchConfig::default()
    };
    if let Some(dir) = cache_dir {
        fetch_cfg.cache_dir = dir.to_path_buf();
    }

    let binary_cfg = BinaryScanConfig {
        enable_ghidra: !flags.no_ghidra,
        max_ghidra_binaries: flags.max_ghidra_binaries,
        ghidra_timeout_secs: flags.ghidra_timeout,
    };

    let llm_cfg = LlmConfig::from_env_or_flags(
        flags.no_llm,
        flags.llm_url.as_deref(),
        flags.llm_key.as_deref(),
        flags.llm_model.as_deref(),
        flags.llm_temp,
    );

    let mut pipeline = ScanPipeline::new(fetch_cfg, binary_cfg, llm_cfg, None)?;
    if let Some(mode) = flags.auditor.as_deref() {
        // `agent` maps to a disabled Jev questioner (the mode match inside
        // `JevConfig::from_env_or_flags` handles it) and reconfigures the
        // agentic auditor; `jev`/`openai` keep their existing path.
        pipeline = pipeline.with_jev_config(JevConfig::from_env_or_flags(flags.no_llm, Some(mode)));
        if matches!(mode, "agent" | "hybrid") {
            pipeline = pipeline
                .with_agent_config(AgentConfig::from_env_or_flags(flags.no_llm, Some(mode)));
        }
    }
    tracing::info!("Stage 4 auditor: {}", pipeline.auditor_mode());

    if let Some(ref yara_path) = flags.yara_rules {
        let loaded = pipeline.load_yara_file(yara_path)?;
        tracing::info!(
            "Loaded {} custom YARA rules from {}",
            loaded,
            yara_path.display()
        );
    }

    if let Some(ref skills_path) = flags.skills_dir {
        let disabled: BTreeSet<String> = flags
            .skills_off
            .iter()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();
        let catalog = antibluff_skills::load_skills_dir(skills_path, &disabled);
        for warning in &catalog.warnings {
            tracing::warn!("skills: {warning}");
        }
        if !catalog.is_empty() {
            tracing::info!(
                "Loaded {} detection skill(s) from {} (digest {})",
                catalog.len(),
                skills_path.display(),
                &catalog.digest[..8.min(catalog.digest.len())]
            );
            pipeline = pipeline.with_skills(&catalog);
        } else if !catalog.warnings.is_empty() {
            tracing::warn!("no detection skill loaded from {}", skills_path.display());
        }
    }

    Ok(pipeline)
}

pub(crate) fn build_scan_options(flags: &CommonScanFlags) -> ScanOptions {
    ScanOptions {
        enable_cve: !flags.no_osv,
        enable_static: true,
        enable_binary: true,
        enable_ghidra: !flags.no_ghidra,
        enable_llm: !flags.no_llm,
        enable_registry_metadata: !flags.no_registry_metadata,
        force_refresh: flags.force_refresh,
        block_on_suspicious: true,
    }
}

pub async fn run_scan(args: ScanArgs) -> Result<()> {
    let pipeline = build_pipeline(&args.common, None)?;
    let scan_opts = build_scan_options(&args.common);

    let mut reports = Vec::new();
    for raw_target in &args.targets {
        let spec = TargetSpec::parse(raw_target)?;
        let report = pipeline.execute(&spec, &scan_opts).await?;
        reports.push(report);
    }

    emit_reports(&reports, args.format, args.output.as_deref())
}
