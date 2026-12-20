use crate::cli::BenchAction;
use antibluff_binary::BinaryScanConfig;
use antibluff_core::{ScanOptions, TargetSpec};
use antibluff_engine::ScanPipeline;
use antibluff_fetch::FetchConfig;
use antibluff_llm::LlmConfig;
use anyhow::Result;
use std::fs;
use std::path::Path;

pub async fn run_bench(action: BenchAction) -> Result<()> {
    match action {
        BenchAction::Compare { left, right } => {
            let left_reports = load_fingerprints(&left)?;
            let right_reports = load_fingerprints(&right)?;
            if left_reports == right_reports {
                println!(
                    "fingerprints match ({} report{})",
                    left_reports.len(),
                    if left_reports.len() == 1 { "" } else { "s" }
                );
                return Ok(());
            }
            let shown = left_reports.len().max(right_reports.len());
            for idx in 0..shown {
                let a = left_reports.get(idx);
                let b = right_reports.get(idx);
                if a == b {
                    continue;
                }
                let target = a
                    .or(b)
                    .and_then(|v| v.get("target"))
                    .and_then(|t| t.get("raw_input"))
                    .and_then(|t| t.as_str())
                    .unwrap_or("(unknown target)");
                eprintln!("fingerprint differs at report {idx} ({target})");
            }
            anyhow::bail!(
                "fingerprints differ ({} vs {} reports)",
                left_reports.len(),
                right_reports.len()
            );
        }
        BenchAction::Run {
            targets_file,
            output,
            osv,
            llm,
            ghidra,
            force_refresh,
        } => {
            let raw = fs::read_to_string(&targets_file)?;
            let targets: Vec<String> = raw
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_string)
                .collect();
            if targets.is_empty() {
                anyhow::bail!("{} has no targets", targets_file.display());
            }
            let fetch_cfg = FetchConfig {
                force_refresh,
                ..FetchConfig::default()
            };
            let binary_cfg = BinaryScanConfig {
                enable_ghidra: ghidra,
                ..BinaryScanConfig::default()
            };
            let llm_cfg = LlmConfig::from_env_or_flags(!llm, None, None, None, None);
            let pipeline = ScanPipeline::new(fetch_cfg, binary_cfg, llm_cfg, None)?;
            let scan_opts = ScanOptions {
                enable_cve: osv,
                enable_static: true,
                enable_binary: true,
                enable_ghidra: ghidra,
                enable_llm: llm,
                enable_registry_metadata: true,
                force_refresh,
                block_on_suspicious: true,
            };
            let mut reports = Vec::new();
            let mut timings = Vec::new();
            for raw_target in &targets {
                let spec = TargetSpec::parse(raw_target)?;
                let report = pipeline.execute(&spec, &scan_opts).await?;
                eprintln!(
                    "{}@{} {} {}ms",
                    report.resolved_name,
                    report.resolved_version,
                    report.verdict,
                    report.timings.get("total_ms").copied().unwrap_or(0)
                );
                timings.push(report.timings.clone());
                reports.push(report.equivalence_fingerprint());
            }
            let doc = serde_json::json!({
                "reports": reports,
                "timings": timings,
            });
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&output, serde_json::to_string_pretty(&doc)?)?;
            eprintln!("wrote {}", output.display());
            Ok(())
        }
    }
}

fn load_fingerprints(path: &Path) -> Result<Vec<serde_json::Value>> {
    let raw = fs::read_to_string(path)?;
    let value: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some(reports) = value.get("reports").and_then(|v| v.as_array()) {
        return Ok(reports.clone());
    }
    if let Some(reports) = value.as_array() {
        return Ok(reports.clone());
    }
    Ok(vec![value])
}
