use antibluff_binary::ghidra::discover_ghidra_environment;
use antibluff_fetch::FetchConfig;
use antibluff_llm::agent::AgentConfig;
use antibluff_llm::jev::JevConfig;
use antibluff_llm::LlmConfig;
use antibluff_static::StaticAnalyzer;
use anyhow::Result;
use colored::Colorize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub fn run_doctor(loaded_env_file: Option<&Path>) -> Result<()> {
    println!(
        "{}",
        "AntiBluff Environment & Toolchain Doctor"
            .bold()
            .bright_cyan()
    );
    println!("--------------------------------------");

    match loaded_env_file {
        Some(path) => println!("  [OK] Loaded .env File   : {}", path.display()),
        None => println!(
            "  [INFO] .env File        : None found in current directory (using process environment)"
        ),
    }

    let fetch_cfg = FetchConfig::default();
    println!(
        "  [OK] Artifact Cache Dir : {}",
        fetch_cfg.cache_dir.display()
    );

    let static_analyzer = StaticAnalyzer::new();
    println!(
        "  [OK] YARA Engine        : {} built-in rules compiled",
        static_analyzer.yara_engine().rules().len()
    );
    println!(
        "  [OK] Tree-sitter AST    : JavaScript, TypeScript, Python, Ruby, Bash grammars active"
    );

    match discover_ghidra_environment() {
        Some(env) => {
            println!(
                "  [OK] Ghidra Headless    : {}",
                env.analyze_headless_path.display()
            );
            println!(
                "  [OK] Ghidra JAVA_HOME   : {}",
                env.java_home
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "system default".to_string())
            );
        }
        None => {
            println!(
                "  [WARN] Ghidra Headless  : Not found (set ANTIBLUFF_GHIDRA_HEADLESS or install via `brew install --cask ghidra`)"
            );
        }
    }

    let llm_cfg = LlmConfig::from_env_or_flags(false, None, None, None, None);
    let jev_cfg = JevConfig::from_env_or_flags(false, None);
    let agent_cfg = AgentConfig::from_env_or_flags(false, None);
    match agent_cfg.provider_description() {
        Some(desc) => println!(
            "  [OK] Agent Deep Audit   : Configured ({desc}); every non-CVE-flagged package gets a tool-driven deep audit (--auditor agent)"
        ),
        None => println!(
            "  [INFO] Agent Deep Audit  : Off (ANTIBLUFF_AUDITOR=agent plus AGENT_BASE_URL/AGENT_API_KEY, or a loopback AGENT_BASE_URL, enables it)"
        ),
    }
    match std::env::var("ANTIBLUFF_SKILLS_DIR") {
        Ok(dir) if !dir.trim().is_empty() => {
            let catalog =
                antibluff_skills::load_skills_dir(&PathBuf::from(&dir), &BTreeSet::new());
            for warning in &catalog.warnings {
                println!("  [WARN] Detection Skill   : {warning}");
            }
            println!(
                "  [OK] Detection Skills   : {} skill(s) loaded from {dir}",
                catalog.len()
            );
        }
        _ => println!(
            "  [INFO] Detection Skills  : Off (--skills-dir or ANTIBLUFF_SKILLS_DIR enables; see docs/07-detection-skills.md)"
        ),
    }
    match jev_cfg.provider_description() {
        Some(desc) => println!("  [OK] Prism Audit        : Configured ({desc})"),
        None => println!(
            "  [INFO] Prism Audit       : Off (set SARVAM_API_KEY or a loopback JEV_BASE_URL to enable; ANTIBLUFF_AUDITOR=openai turns it off)"
        ),
    }
    match (llm_cfg.provider_description(), jev_cfg.enabled) {
        (Some(desc), true) => println!(
            "  [OK] LLM Zero-Day Audit : Configured ({desc}); reads only the packages Prism cannot decide"
        ),
        (Some(desc), false) => println!("  [OK] LLM Zero-Day Audit : Configured ({desc})"),
        (None, true) => println!(
            "  [WARN] LLM Zero-Day Audit: Not configured; packages Prism cannot decide keep their static verdict (set LLM_API_KEY or SARVAM_API_KEY)"
        ),
        (None, false) => println!(
            "  [INFO] LLM Zero-Day Audit: Offline/Deterministic mode (set LLM_API_KEY, SARVAM_API_KEY, or a loopback LLM_BASE_URL to enable)"
        ),
    }

    Ok(())
}
