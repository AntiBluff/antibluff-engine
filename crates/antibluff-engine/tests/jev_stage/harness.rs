//! Shared pipeline constructors, fixture helpers, and report accessors for Jev integration tests.

use antibluff_binary::BinaryScanConfig;
use antibluff_core::{Finding, ScanOptions, ScanReport, TargetSpec};
use antibluff_engine::ScanPipeline;
use antibluff_fetch::FetchConfig;
use antibluff_llm::jev::{JevConfig, JevProtocol};
use antibluff_llm::LlmConfig;
use std::fs;
use std::path::Path;

pub const PLAIN: &str = "module.exports = function add(a, b) { return a + b; };\n";
/// Trips no static rule on its own, but can reach the network, so the sweep sends it.
pub const QUIET_NETWORK: &str =
    "// MARKER\nconst https = require('https');\nmodule.exports = (u, cb) => https.get(u, cb);\n";

pub fn write_package(root: &Path, files: &[(&str, &str)]) {
    for (name, content) in files {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

pub fn pipeline(
    cache_dir: &Path,
    jev_url: Option<&str>,
    generative_url: Option<&str>,
) -> ScanPipeline {
    pipeline_with(cache_dir, jev_url, generative_url, true)
}

/// The same pipeline with the Jev questioner speaking the OpenAI-compatible
/// chat protocol instead of SystemOne.
pub fn chat_pipeline(
    cache_dir: &Path,
    jev_url: &str,
    generative_url: Option<&str>,
) -> ScanPipeline {
    pipeline_with_protocol(
        cache_dir,
        Some(jev_url),
        generative_url,
        true,
        JevProtocol::OpenAiChat,
    )
}

pub fn pipeline_with(
    cache_dir: &Path,
    jev_url: Option<&str>,
    generative_url: Option<&str>,
    overrule_static: bool,
) -> ScanPipeline {
    pipeline_with_protocol(
        cache_dir,
        jev_url,
        generative_url,
        overrule_static,
        JevProtocol::SystemOne,
    )
}

pub fn pipeline_with_protocol(
    cache_dir: &Path,
    jev_url: Option<&str>,
    generative_url: Option<&str>,
    overrule_static: bool,
    protocol: JevProtocol,
) -> ScanPipeline {
    let llm = match generative_url {
        Some(url) => LlmConfig {
            enabled: true,
            disabled_by_caller: false,
            base_url: url.to_string(),
            api_key: Some("test".into()),
            model: "generative-test".into(),
            temperature: 0.0,
            max_slices: 6,
            timeout_secs: 20,
            reasoning_effort: None,
            max_tokens: None,
            prompts: Default::default(),
        },
        // No key: the generative auditor is off, but the caller did not turn the stage off.
        None => LlmConfig {
            enabled: false,
            disabled_by_caller: false,
            base_url: String::new(),
            api_key: None,
            model: String::new(),
            temperature: 0.0,
            max_slices: 6,
            timeout_secs: 20,
            reasoning_effort: None,
            max_tokens: None,
            prompts: Default::default(),
        },
    };
    let jev = match jev_url {
        Some(url) => JevConfig {
            enabled: true,
            base_url: url.to_string(),
            api_key: Some("test".into()),
            model: "jev-test".into(),
            temperature: 0.0,
            concurrency: 4,
            max_slices: 6,
            part_chars: antibluff_llm::jev::questions::PART_CHARS,
            max_prompt_tokens: match protocol {
                JevProtocol::SystemOne => {
                    antibluff_llm::jev::questions::DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS
                }
                JevProtocol::OpenAiChat => 0,
            },
            max_parts: antibluff_llm::jev::questions::MAX_PARTS,
            sweep_budget_chars: 600_000,
            sweep_max_files: 24,
            hybrid_agent_broad_floor: 0.15,
            timeout_secs: 20,
            round_timeout_secs: 60,
            corroborate_static_above: 0.3,
            corroborate_manifest_above: 0.15,
            corroborate_llm_above: 0.4,
            overrule_static,
            question_overrides: Default::default(),
            question_arrangement: Default::default(),
            context: Default::default(),
            protocol,
            chat_system_prompt: None,
        },
        None => JevConfig::disabled(),
    };
    ScanPipeline::new(
        FetchConfig {
            cache_dir: cache_dir.to_path_buf(),
            force_refresh: false,
            timeout_secs: 30,
            fetch_previous_version: false,
        },
        BinaryScanConfig {
            enable_ghidra: false,
            ..BinaryScanConfig::default()
        },
        llm,
        None,
    )
    .unwrap()
    .with_jev_config(jev)
}

pub fn hybrid_pipeline(
    cache_dir: &Path,
    jev_url: &str,
    generative_url: &str,
    agent_url: &str,
    broad_floor: f64,
) -> ScanPipeline {
    let agent = antibluff_llm::AgentConfig::from_settings(
        false,
        agent_url,
        Some("test"),
        "agent-test",
        0.0,
        20,
        60,
        4,
        8,
    );
    let mut jev = JevConfig::from_settings(
        true,
        jev_url,
        Some("test".into()),
        "jev-test",
        0.0,
        2,
        6,
        600_000,
        20,
        60,
        0.3,
        0.15,
        0.4,
        true,
    )
    .with_hybrid_agent_broad_floor(broad_floor);
    jev.sweep_max_files = 24;
    let llm = LlmConfig {
        enabled: true,
        disabled_by_caller: false,
        base_url: generative_url.to_string(),
        api_key: Some("test".into()),
        model: "generative-test".into(),
        temperature: 0.0,
        max_slices: 6,
        timeout_secs: 20,
        reasoning_effort: None,
        max_tokens: None,
        prompts: Default::default(),
    };
    ScanPipeline::new(
        FetchConfig {
            cache_dir: cache_dir.to_path_buf(),
            force_refresh: false,
            timeout_secs: 30,
            fetch_previous_version: false,
        },
        BinaryScanConfig {
            enable_ghidra: false,
            ..BinaryScanConfig::default()
        },
        llm,
        None,
    )
    .unwrap()
    .with_jev_config(jev)
    .with_agent_config(agent)
}

pub async fn scan(pipeline: &ScanPipeline, package: &Path) -> ScanReport {
    let spec = TargetSpec::parse(package.to_str().unwrap()).unwrap();
    let options = ScanOptions {
        enable_cve: false,
        enable_ghidra: false,
        ..ScanOptions::default()
    };
    pipeline.execute(&spec, &options).await.unwrap()
}

pub fn outcome(report: &ScanReport) -> u64 {
    report.timings["jev_outcome_code"]
}

pub fn jev_findings(report: &ScanReport) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("JEV-AUDIT-"))
        .collect()
}
