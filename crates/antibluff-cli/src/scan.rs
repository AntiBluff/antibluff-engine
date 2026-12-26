use crate::cli::ScanArgs;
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

pub async fn run_scan(args: ScanArgs) -> Result<()> {
    let fetch_cfg = FetchConfig {
        force_refresh: args.force_refresh,
        ..FetchConfig::default()
    };

    let default_binary_cfg = BinaryScanConfig::default();
    let binary_cfg = BinaryScanConfig {
        enable_ghidra: !args.no_ghidra,
        max_ghidra_binaries: args.max_ghidra_binaries,
        ghidra_timeout_secs: args.ghidra_timeout,
        skip_ghidra_on_hard_invariant: if args.force_ghidra {
            false
        } else {
            default_binary_cfg.skip_ghidra_on_hard_invariant
        },
    };

    let llm_cfg = LlmConfig::from_env_or_flags(
        args.no_llm,
        args.llm_url.as_deref(),
        args.llm_key.as_deref(),
        args.llm_model.as_deref(),
        args.llm_temp,
    );

    let mut pipeline = ScanPipeline::new(fetch_cfg, binary_cfg, llm_cfg, None)?;
    if let Some(mode) = args.auditor.as_deref() {
        // `agent` maps to a disabled Jev questioner (the mode match inside
        // `JevConfig::from_env_or_flags` handles it) and reconfigures the
        // agentic auditor; `jev`/`openai` keep their existing path.
        pipeline = pipeline.with_jev_config(JevConfig::from_env_or_flags(args.no_llm, Some(mode)));
        if matches!(mode, "agent" | "hybrid") {
            pipeline =
                pipeline.with_agent_config(AgentConfig::from_env_or_flags(args.no_llm, Some(mode)));
        }
    }
    tracing::info!("Stage 4 auditor: {}", pipeline.auditor_mode());

    if let Some(ref yara_path) = args.yara_rules {
        let loaded = pipeline.load_yara_file(yara_path)?;
        tracing::info!(
            "Loaded {} custom YARA rules from {}",
            loaded,
            yara_path.display()
        );
    }

    if let Some(ref skills_path) = args.skills_dir {
        let disabled: BTreeSet<String> = args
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

    let scan_opts = ScanOptions {
        enable_cve: !args.no_osv,
        enable_static: true,
        enable_binary: true,
        enable_ghidra: !args.no_ghidra,
        enable_llm: !args.no_llm,
        enable_registry_metadata: !args.no_registry_metadata,
        force_refresh: args.force_refresh,
        block_on_suspicious: true,
    };

    let mut reports = Vec::new();
    for raw_target in &args.targets {
        let spec = TargetSpec::parse(raw_target)?;
        let report = pipeline.execute(&spec, &scan_opts).await?;
        reports.push(report);
    }

    emit_reports(&reports, args.format, args.output.as_deref())
}
