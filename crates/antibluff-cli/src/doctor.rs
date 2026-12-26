use antibluff_binary::ghidra::{probe_ghidra_readiness, GhidraReadiness, MIN_SUPPORTED_JDK_MAJOR};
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

    let ghidra = probe_ghidra_readiness();
    for line in format_ghidra_readiness_lines(&ghidra) {
        println!("{line}");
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

pub(crate) fn format_ghidra_readiness_lines(readiness: &GhidraReadiness) -> Vec<String> {
    let mut lines = Vec::with_capacity(4);
    match &readiness.analyze_headless_path {
        Some(path) => lines.push(format!("  [OK] Ghidra Headless    : {}", path.display())),
        None => lines.push(
            "  [WARN] Ghidra Headless  : Not found (set ANTIBLUFF_GHIDRA_HEADLESS or install via `brew install --cask ghidra`)"
                .to_string(),
        ),
    }

    match &readiness.java_home {
        Some(home) => lines.push(format!("  [OK] Ghidra JAVA_HOME   : {}", home.display())),
        None => lines.push("  [INFO] Ghidra JAVA_HOME : system default (PATH)".to_string()),
    }

    match (&readiness.jvm_version, &readiness.jvm_error) {
        (Some(jvm), _) if jvm.major >= MIN_SUPPORTED_JDK_MAJOR => {
            lines.push(format!(
                "  [OK] Ghidra JVM Version : {} (JDK {})",
                jvm.version, jvm.major
            ));
        }
        (Some(jvm), _) => {
            lines.push(format!(
                "  [WARN] Ghidra JVM       : {} (JDK {} < required JDK {})",
                jvm.version, jvm.major, MIN_SUPPORTED_JDK_MAJOR
            ));
        }
        (None, Some(err)) => {
            lines.push(format!("  [WARN] Ghidra JVM       : {err}"));
        }
        (None, None) => {
            lines.push("  [WARN] Ghidra JVM       : Not detected".to_string());
        }
    }

    if readiness.ready {
        lines.push(
            "  [OK] Stage-3 Ghidra     : Ready (headless binary decompilation available)"
                .to_string(),
        );
    } else if readiness.analyze_headless_path.is_none() {
        lines.push(
            "  [INFO] Stage-3 Ghidra   : Unavailable (Goblin native triage still active; install Ghidra to enable decompilation)"
                .to_string(),
        );
    } else {
        lines.push(format!(
            "  [WARN] Stage-3 Ghidra   : Not ready (requires JDK {}+ in JAVA_HOME or PATH)",
            MIN_SUPPORTED_JDK_MAJOR
        ));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_binary::ghidra::JvmVersionInfo;

    #[test]
    fn formats_ready_ghidra_diagnostics() {
        let readiness = GhidraReadiness {
            analyze_headless_path: Some(PathBuf::from("/opt/ghidra/support/analyzeHeadless")),
            java_home: Some(PathBuf::from("/opt/openjdk@25/Home")),
            java_binary: Some(PathBuf::from("/opt/openjdk@25/Home/bin/java")),
            jvm_version: Some(JvmVersionInfo {
                version: "25.0.1".into(),
                major: 25,
                raw_line: "openjdk version \"25.0.1\" 2025-10-21".into(),
            }),
            jvm_error: None,
            ready: true,
        };
        let joined = format_ghidra_readiness_lines(&readiness).join("\n");
        assert!(joined.contains("[OK] Ghidra Headless"));
        assert!(joined.contains("/opt/ghidra/support/analyzeHeadless"));
        assert!(joined.contains("[OK] Ghidra JAVA_HOME"));
        assert!(joined.contains("25.0.1 (JDK 25)"));
        assert!(joined.contains("[OK] Stage-3 Ghidra     : Ready"));
    }

    #[test]
    fn formats_outdated_jdk_and_missing_ghidra_warnings() {
        let outdated = GhidraReadiness {
            analyze_headless_path: Some(PathBuf::from("/opt/ghidra/support/analyzeHeadless")),
            java_home: None,
            java_binary: Some(PathBuf::from("java")),
            jvm_version: Some(JvmVersionInfo {
                version: "1.8.0_421".into(),
                major: 8,
                raw_line: "java version \"1.8.0_421\"".into(),
            }),
            jvm_error: None,
            ready: false,
        };
        let joined = format_ghidra_readiness_lines(&outdated).join("\n");
        assert!(joined.contains("[WARN] Ghidra JVM"));
        assert!(joined.contains("JDK 8 < required JDK 17"));
        assert!(joined.contains("[WARN] Stage-3 Ghidra   : Not ready"));

        let missing = GhidraReadiness {
            analyze_headless_path: None,
            java_home: None,
            java_binary: Some(PathBuf::from("java")),
            jvm_version: None,
            jvm_error: Some("Failed to execute `java -version`: No such file".into()),
            ready: false,
        };
        let missing_joined = format_ghidra_readiness_lines(&missing).join("\n");
        assert!(missing_joined.contains("[WARN] Ghidra Headless  : Not found"));
        assert!(missing_joined.contains("[INFO] Stage-3 Ghidra   : Unavailable"));
    }
}
