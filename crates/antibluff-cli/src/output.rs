use crate::cli::OutputFormat;
use antibluff_core::{sarif::to_sarif_runs, RiskVerdict, ScanReport, Severity};
use anyhow::Result;
use colored::Colorize;
use std::fs;
use std::path::Path;

pub fn emit_reports(
    reports: &[ScanReport],
    format: OutputFormat,
    output: Option<&Path>,
) -> Result<()> {
    match format {
        OutputFormat::Terminal => {
            for rep in reports {
                print_terminal_report(rep);
            }
            if let Some(out_path) = output {
                let json_str = serde_json::to_string_pretty(reports)?;
                fs::write(out_path, json_str)?;
                eprintln!("Saved JSON report to {}", out_path.display());
            }
        }
        OutputFormat::Json => {
            let json_str = if reports.len() == 1 {
                serde_json::to_string_pretty(&reports[0])?
            } else {
                serde_json::to_string_pretty(reports)?
            };
            if let Some(out_path) = output {
                fs::write(out_path, &json_str)?;
            } else {
                println!("{json_str}");
            }
        }
        OutputFormat::Sarif => {
            let sarif_doc = to_sarif_runs(reports);
            let sarif_str = serde_json::to_string_pretty(&sarif_doc)?;
            if let Some(out_path) = output {
                fs::write(out_path, &sarif_str)?;
            } else {
                println!("{sarif_str}");
            }
        }
    }
    Ok(())
}

pub fn print_terminal_report(report: &ScanReport) {
    println!(
        "\n{}",
        "================================================================================"
            .bright_blue()
    );
    println!(
        "{} {}@{} ({})",
        "ANTIBLUFF SCAN REPORT:".bold().bright_white(),
        report.resolved_name.bold().cyan(),
        report.resolved_version.cyan(),
        report.target.ecosystem.to_string().yellow()
    );
    println!(
        "{}",
        "================================================================================"
            .bright_blue()
    );
    println!("  Archive SHA-256 : {}", report.archive_sha256);
    println!("  Files Scanned   : {}", report.files_scanned);
    println!("  Native Binaries : {}", report.binaries.len());
    println!(
        "  Taint/Sink Slices: {} (LLM Auditor: {})",
        report.suspicious_slices_analyzed,
        report
            .llm_provider
            .as_deref()
            .unwrap_or("disabled / offline deterministic mode")
    );

    let verdict_colored = match report.verdict {
        RiskVerdict::Clean => report.verdict.to_string().bright_green().bold(),
        RiskVerdict::LowRisk => report.verdict.to_string().yellow().bold(),
        RiskVerdict::Suspicious => report.verdict.to_string().bright_yellow().bold(),
        RiskVerdict::MaliciousOrCritical => report.verdict.to_string().bright_red().bold(),
    };
    println!(
        "  Risk Score      : {}/100  [{}]",
        report.risk_score, verdict_colored
    );
    if !report.suppressions.is_empty() {
        let (eff_score, eff_verdict) = report.effective_score_and_verdict();
        let new_count = report
            .findings
            .len()
            .saturating_sub(report.suppressions.len());
        println!(
            "  Baseline        : {} suppressed, {} new (effective: {}/100 [{}])",
            report.suppressions.len(),
            new_count,
            eff_score,
            eff_verdict
        );
    }
    if !report.timings.is_empty() {
        let line = report
            .timings
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(" ");
        println!("  Timings         : {line}");
    }
    if let Some(usage) = &report.usage {
        let models = [usage.jev.as_ref(), usage.llm.as_ref(), usage.agent.as_ref()]
            .into_iter()
            .flatten()
            .map(|spend| {
                format!(
                    "{}: {} req, {} in / {} out tok",
                    spend.model, spend.requests, spend.input_tokens, spend.output_tokens
                )
            })
            .collect::<Vec<_>>();
        if !models.is_empty() {
            println!(
                "  Model Spend     : {}  (cpu {} ms, wall {} ms)",
                models.join(" | "),
                usage.cpu_ms,
                usage.wall_ms
            );
        } else {
            println!(
                "  CPU / Wall      : {} ms / {} ms",
                usage.cpu_ms, usage.wall_ms
            );
        }
    }

    print_binaries_section(report);
    print_findings_section(report);
    println!();
}

fn print_binaries_section(report: &ScanReport) {
    if report.binaries.is_empty() {
        return;
    }
    println!(
        "\n{}",
        "--- Native Binary Reverse Engineering Summary ---".bold()
    );
    for bin in &report.binaries {
        println!(
            "  * {} [{} | arch: {:?} | stripped: {} | RWX: {} | max_entropy: {:.2} | Ghidra: {} ({} funcs, {} sink funcs)]",
            bin.relative_path.bold(),
            bin.format,
            bin.architectures,
            bin.is_stripped,
            bin.has_rwx_segments,
            bin.max_section_entropy,
            if bin.ghidra_analyzed { "YES" } else { "NO" },
            bin.ghidra_functions_total,
            bin.ghidra_sink_functions.len()
        );
        if !bin.suspicious_imports.is_empty() {
            println!(
                "    Suspicious Imports: {}",
                bin.suspicious_imports.join(", ").yellow()
            );
        }
        for gf in &bin.ghidra_sink_functions {
            if gf
                .matched_sinks
                .iter()
                .any(|s| s != "entry_or_core_function")
            {
                println!(
                    "    Ghidra Sink Function: {} @ {} -> sinks: {:?}, callers: {:?}",
                    gf.name.bright_cyan(),
                    gf.address,
                    gf.matched_sinks,
                    gf.callers
                );
            }
        }
    }
}

fn print_findings_section(report: &ScanReport) {
    if report.findings.is_empty() {
        println!(
            "\n  {}",
            "No known CVEs or malicious behavioral indicators detected.".bright_green()
        );
        return;
    }
    println!(
        "\n{} ({} total)",
        "--- Security & Behavioral Findings ---".bold(),
        report.findings.len()
    );
    let suppressed_fps: std::collections::HashSet<&str> = report
        .suppressions
        .iter()
        .map(|s| s.fingerprint.as_str())
        .collect();
    for (idx, f) in report.findings.iter().enumerate() {
        let sev_badge = match f.severity {
            Severity::Critical => format!("[{}]", f.severity).bright_red().bold(),
            Severity::High => format!("[{}]", f.severity).red().bold(),
            Severity::Medium => format!("[{}]", f.severity).yellow().bold(),
            Severity::Low | Severity::Info => format!("[{}]", f.severity).blue().bold(),
        };
        let suppressed_badge = if suppressed_fps.contains(f.fingerprint().as_str()) {
            format!(" {}", "[SUPPRESSED: baseline]".dimmed())
        } else {
            String::new()
        };
        let loc = match (&f.file_path, f.start_line) {
            (Some(p), Some(l)) => format!("{p}:{l}"),
            (Some(p), None) => p.clone(),
            _ => report.resolved_name.clone(),
        };
        println!(
            "\n  {}. {} {} ({}) — {}{}",
            idx + 1,
            sev_badge,
            f.rule_id.bold(),
            f.engine.to_string().cyan(),
            f.title.bold(),
            suppressed_badge
        );
        println!("     Location   : {}", loc.underline());
        println!(
            "     Category   : {} (Confidence: {})",
            f.category, f.confidence
        );
        println!("     Description: {}", f.description);
        if let Some(ref snippet) = f.evidence_snippet {
            let compact = snippet
                .lines()
                .take(6)
                .map(|l| {
                    if l.chars().count() > 200 {
                        let prefix: String = l.chars().take(200).collect();
                        format!("{prefix}...")
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n                  ");
            println!("     Evidence   : {}", compact.dimmed());
        }
        if let Some(ref rem) = f.remediation {
            println!("     Remediation: {}", rem.green());
        }
    }
}
