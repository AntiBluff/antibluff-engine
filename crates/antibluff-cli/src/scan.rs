use crate::cli::{FailOn, ScanArgs};
use crate::output::emit_reports;
use antibluff_binary::BinaryScanConfig;
use antibluff_core::{Baseline, RiskVerdict, ScanOptions, ScanReport, TargetSpec};
use antibluff_engine::ScanPipeline;
use antibluff_fetch::FetchConfig;
use antibluff_llm::agent::AgentConfig;
use antibluff_llm::jev::JevConfig;
use antibluff_llm::LlmConfig;
use anyhow::Result;
use std::collections::BTreeSet;

/// Distinct non-zero exit code returned when `--fail-on` is triggered by a scan verdict.
/// Exit code 1 is reserved for runtime errors and exit code 2 for CLI argument errors.
pub const EXIT_CODE_POLICY_FAILED: u8 = 3;

pub fn evaluate_fail_on(reports: &[ScanReport], fail_on: Option<FailOn>) -> Option<RiskVerdict> {
    let threshold = fail_on?;
    reports
        .iter()
        .map(|report| report.effective_score_and_verdict().1)
        .filter(|verdict| threshold.triggered_by(*verdict))
        .max()
}

pub async fn run_scan(args: ScanArgs) -> Result<u8> {
    let baseline = match args.baseline.as_deref() {
        Some(path) => {
            let loaded = Baseline::from_path(path)?;
            tracing::info!(
                "Loaded {} baseline fingerprint(s) from {}",
                loaded.len(),
                path.display()
            );
            Some(loaded)
        }
        None => None,
    };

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
        let mut report = pipeline.execute(&spec, &scan_opts).await?;
        if let Some(ref base) = baseline {
            let diff = base.apply(&mut report);
            tracing::info!(
                "Baseline diff for {}@{}: {} suppressed, {} new (effective verdict: {})",
                report.resolved_name,
                report.resolved_version,
                diff.suppressed_findings,
                diff.new_findings,
                diff.effective_verdict
            );
        }
        reports.push(report);
    }

    emit_reports(&reports, args.format, args.output.as_deref())?;

    if let Some(worst_verdict) = evaluate_fail_on(&reports, args.fail_on) {
        let threshold = args.fail_on.expect("evaluated Some threshold");
        let failing_count = reports
            .iter()
            .filter(|r| threshold.triggered_by(r.effective_score_and_verdict().1))
            .count();
        eprintln!(
            "CI gate failed: {failing_count}/{} target(s) met or exceeded --fail-on {} (worst verdict: {worst_verdict})",
            reports.len(),
            threshold.label()
        );
        return Ok(EXIT_CODE_POLICY_FAILED);
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn report_with_verdict(verdict: RiskVerdict) -> ScanReport {
        ScanReport {
            scanned_at: Utc::now(),
            target: TargetSpec::parse("npm:demo@1.0.0").unwrap(),
            resolved_name: "demo".to_string(),
            resolved_version: "1.0.0".to_string(),
            archive_sha256: "abc".to_string(),
            files_scanned: 1,
            risk_score: 0,
            verdict,
            findings: Vec::new(),
            binaries: Vec::new(),
            suspicious_slices_analyzed: 0,
            llm_auditor_used: false,
            llm_provider: None,
            engine_version: String::new(),
            cache_hit: false,
            timings: BTreeMap::new(),
            cve_targets: Vec::new(),
            trusted_provider: None,
            usage: None,
            suppressions: Vec::new(),
        }
    }

    #[test]
    fn fail_on_thresholds_match_expected_verdicts() {
        let clean = vec![report_with_verdict(RiskVerdict::Clean)];
        let low = vec![report_with_verdict(RiskVerdict::LowRisk)];
        let suspicious = vec![report_with_verdict(RiskVerdict::Suspicious)];
        let malicious = vec![report_with_verdict(RiskVerdict::MaliciousOrCritical)];
        let mixed = vec![
            report_with_verdict(RiskVerdict::Clean),
            report_with_verdict(RiskVerdict::Suspicious),
            report_with_verdict(RiskVerdict::LowRisk),
        ];

        assert_eq!(evaluate_fail_on(&malicious, None), None);

        assert_eq!(evaluate_fail_on(&clean, Some(FailOn::Low)), None);
        assert_eq!(
            evaluate_fail_on(&low, Some(FailOn::Low)),
            Some(RiskVerdict::LowRisk)
        );

        assert_eq!(evaluate_fail_on(&low, Some(FailOn::Suspicious)), None);
        assert_eq!(
            evaluate_fail_on(&suspicious, Some(FailOn::Suspicious)),
            Some(RiskVerdict::Suspicious)
        );
        assert_eq!(
            evaluate_fail_on(&mixed, Some(FailOn::Suspicious)),
            Some(RiskVerdict::Suspicious)
        );

        assert_eq!(evaluate_fail_on(&suspicious, Some(FailOn::Malicious)), None);
        assert_eq!(
            evaluate_fail_on(&malicious, Some(FailOn::Malicious)),
            Some(RiskVerdict::MaliciousOrCritical)
        );
    }

    #[test]
    fn fail_on_excludes_baseline_suppressed_findings() {
        use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

        let existing = Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Command execution".to_string(),
            description: "Executes shell command".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::AstTaint,
            file_path: Some("install.js".to_string()),
            file_kind: None,
            start_line: Some(4),
            end_line: Some(4),
            evidence_snippet: Some("execSync(cmd)".to_string()),
            cve_ids: Vec::new(),
            cwe_ids: vec!["CWE-78".to_string()],
            remediation: None,
        };

        let mut base_report = report_with_verdict(RiskVerdict::Suspicious);
        base_report.findings = vec![existing.clone()];
        let baseline = Baseline::from_reports(&[base_report]);

        let mut current = report_with_verdict(RiskVerdict::Suspicious);
        current.findings = vec![existing];
        baseline.apply(&mut current);

        assert_eq!(evaluate_fail_on(&[current], Some(FailOn::Low)), None);
    }
}
