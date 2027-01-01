use antibluff_binary::ghidra::discover_ghidra_environment;
use antibluff_core::{
    ArtifactFile, Ecosystem, ExtractedArtifact, FileKind, SuspiciousSlice, TargetSpec,
};
use antibluff_fetch::FetchConfig;
use antibluff_llm::agent::AgentConfig;
use antibluff_llm::jev::{AuditUnit, JevAuditor, JevConfig, PackageState};
use antibluff_llm::prompts::ContextTextOverrides;
use antibluff_llm::{build_project_context, LlmAuditor, LlmConfig};
use antibluff_static::StaticAnalyzer;
use anyhow::Result;
use colored::Colorize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const PROBE_CODE: &str = "module.exports = function add(a, b) { return a + b; };\n";
static PROBE_SEQ: AtomicUsize = AtomicUsize::new(0);

struct ProbeTempDir(PathBuf);

impl ProbeTempDir {
    fn new() -> Self {
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "antibluff-doctor-probe-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for ProbeTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ProbeResult {
    label: &'static str,
    model: String,
    ok: bool,
    latency_ms: u64,
    detail: String,
}

fn build_probe_artifact(dir: &Path) -> ExtractedArtifact {
    let file = dir.join("index.js");
    let _ = std::fs::write(&file, PROBE_CODE);
    ExtractedArtifact {
        target: TargetSpec::parse("npm:antibluff-doctor-probe")
            .expect("constant doctor probe target parses"),
        resolved_name: "antibluff-doctor-probe".to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: Vec::new(),
        archive_sha256: String::new(),
        extract_dir: dir.to_path_buf(),
        files: vec![ArtifactFile {
            relative_path: "index.js".to_string(),
            absolute_path: file,
            size_bytes: PROBE_CODE.len() as u64,
            sha256: String::new(),
            kind: FileKind::JavaScript,
        }],
        dependencies: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

async fn probe_jev(cfg: JevConfig) -> ProbeResult {
    let model = cfg.model.clone();
    let temp = ProbeTempDir::new();
    let artifact = build_probe_artifact(&temp.0);
    let ctx = build_project_context(
        Ecosystem::Npm,
        &artifact,
        None,
        &[],
        &[],
        &ContextTextOverrides::default(),
    );
    let package = PackageState::new("antibluff-doctor-probe", "1.0.0", &ctx);
    let unit = AuditUnit {
        id: "probe".to_string(),
        file_path: "probe.js".to_string(),
        language: "javascript".to_string(),
        start_line: 1,
        end_line: 1,
        trigger_reason: "doctor live probe".to_string(),
        sources: Vec::new(),
        sinks: Vec::new(),
        code: PROBE_CODE.to_string(),
        code_truncated: false,
        strong_static_linked: false,
        swept: false,
    };
    let auditor = JevAuditor::new(cfg);
    let started = Instant::now();
    let round = auditor.audit_units_live(&package, &[unit]).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    let ok = round.failed_requests == 0 && round.first_error.is_none();
    let detail = if ok {
        format!(
            "{} req, {} in / {} out tokens, outcome={:?}",
            round.requests,
            round.input_tokens,
            round.output_tokens,
            round.outcome()
        )
    } else {
        round
            .first_error
            .unwrap_or_else(|| "probe request failed".to_string())
    };
    ProbeResult {
        label: "Prism Live Probe",
        model,
        ok,
        latency_ms,
        detail,
    }
}

async fn probe_llm(cfg: LlmConfig) -> ProbeResult {
    let model = cfg.model.clone();
    let slice = SuspiciousSlice {
        id: "probe".to_string(),
        file_path: "probe.js".to_string(),
        language: "javascript".to_string(),
        trigger_reason: "doctor live probe".to_string(),
        sources: Vec::new(),
        sinks: Vec::new(),
        start_line: 1,
        end_line: 1,
        code: PROBE_CODE.to_string(),
    };
    let auditor = LlmAuditor::new(cfg);
    let started = Instant::now();
    let outcome = auditor
        .audit_slices_detailed_live(
            Ecosystem::Npm,
            "antibluff-doctor-probe",
            "1.0.0",
            None,
            None,
            &[],
            &[slice],
        )
        .await;
    let latency_ms = started.elapsed().as_millis() as u64;
    let ok = outcome.completed;
    let detail = if ok {
        let benign = outcome
            .slice_verdicts
            .iter()
            .filter(|v| !v.is_malicious_or_vulnerable)
            .count();
        format!(
            "{} verdict(s) ({benign} benign), {} in / {} out tokens",
            outcome.slice_verdicts.len(),
            outcome.usage.input_tokens,
            outcome.usage.output_tokens
        )
    } else {
        outcome
            .last_error
            .unwrap_or_else(|| "probe request failed".to_string())
    };
    ProbeResult {
        label: "LLM Live Probe",
        model,
        ok,
        latency_ms,
        detail,
    }
}

pub async fn run_doctor(loaded_env_file: Option<&Path>, probe: bool) -> Result<u8> {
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

    if !probe {
        return Ok(0);
    }

    println!();
    println!(
        "{}",
        "Stage-4 Live Auditor Probes (replay cache bypassed)"
            .bold()
            .bright_cyan()
    );
    println!("---------------------------------------------------");

    if !jev_cfg.enabled && !llm_cfg.enabled {
        println!("  [INFO] Stage-4 Probe    : No Stage-4 auditors configured to probe");
        return Ok(0);
    }

    let jev_fut = async {
        if jev_cfg.enabled {
            Some(probe_jev(jev_cfg).await)
        } else {
            None
        }
    };
    let llm_fut = async {
        if llm_cfg.enabled {
            Some(probe_llm(llm_cfg).await)
        } else {
            None
        }
    };
    let (jev_res, llm_res) = tokio::join!(jev_fut, llm_fut);

    let mut all_ok = true;
    for res in [jev_res, llm_res].into_iter().flatten() {
        if res.ok {
            println!(
                "  [OK] {:<18} : Ready ({} ms, model={}, {})",
                res.label, res.latency_ms, res.model, res.detail
            );
        } else {
            all_ok = false;
            println!(
                "  [FAIL] {:<16} : Failed ({} ms, model={}) - {}",
                res.label, res.latency_ms, res.model, res.detail
            );
        }
    }

    Ok(if all_ok { 0 } else { 1 })
}
